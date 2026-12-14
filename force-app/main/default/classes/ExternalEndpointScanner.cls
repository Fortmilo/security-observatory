public inherited sharing class ExternalEndpointScanner {
    private static final String SECTION = 'Named Credentials';
    private static final String NAMED_CREDENTIAL_METRIC_KEY = 'external_endpoints.named_credentials_count';
    private static final String EXTERNAL_CREDENTIAL_METRIC_KEY = 'external_endpoints.external_credentials_count';
    private static final String REMOTE_SITE_METRIC_KEY = 'external_endpoints.remote_site_settings_count';
    private static final String CORS_METRIC_KEY = 'external_endpoints.cors_origins_count';
    private static final String CSP_METRIC_KEY = 'external_endpoints.csp_trusted_sites_count';
    private static final String HARD_CODED_METRIC_KEY = 'external_endpoints.hard_coded_apex_endpoint_count';
    private static final String NON_NAMED_ENDPOINT_METRIC_KEY = 'external_endpoints.non_named_credential_endpoint_count';
    private static final String HTTP_ENDPOINT_METRIC_KEY = 'external_endpoints.http_endpoint_count';
    private static final String BROAD_ORIGIN_METRIC_KEY = 'external_endpoints.broad_origin_or_csp_count';
    private static final String COVERAGE_CHECK_METRIC_KEY = 'external_endpoints.coverage_check';
    private static final String HARD_CODED_RULE_KEY = 'external_endpoints.hard_coded_apex_endpoint';
    private static final String HTTP_RULE_KEY = 'external_endpoints.http_endpoint';
    private static final String REMOTE_SITE_RULE_KEY = 'external_endpoints.remote_site_review';
    private static final String BROAD_ORIGIN_RULE_KEY = 'external_endpoints.broad_origin_or_csp';
    private static final String COVERAGE_RULE_KEY = 'external_endpoints.source_coverage_limited';
    private static final String COVERAGE_STATUS_AVAILABLE = 'Available';
    private static final String COVERAGE_STATUS_PARTIAL = 'Partial';
    private static final String COVERAGE_STATUS_UNAVAILABLE = 'Unavailable';
    private static final Integer MAX_RECORDS_PER_SOURCE = 5000;
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Integer MAX_FINDINGS = 200;

    @TestVisible
    private static List<EndpointRecord> testEndpointRecords;

    @TestVisible
    private static String testCoverageStatusOverride;

    @TestVisible
    private static List<String> testCoverageNotesOverride;

    @TestVisible
    private interface QueryRowsProvider {
        Set<String> getFieldNames(String objectApiName);

        List<Map<String, Object>> queryRows(
            String objectApiName,
            List<String> selectedFields
        );
    }

    private with sharing class DatabaseQueryRowsProvider implements QueryRowsProvider {
        public Set<String> getFieldNames(String objectApiName) {
            if (objectApiName == 'NamedCredential') {
                Schema.DescribeSObjectResult objectDescribe = Schema.getGlobalDescribe()
                    .get(objectApiName)
                    .getDescribe();
                return readableNamedCredentialFields(
                    objectDescribe.fields.getMap(),
                    objectDescribe.isAccessible()
                );
            }
            return new Set<String>(getFieldMap(objectApiName).keySet());
        }

        public List<Map<String, Object>> queryRows(
            String objectApiName,
            List<String> selectedFields
        ) {
            String queryText =
                'SELECT ' +
                String.join(selectedFields, ', ') +
                ' FROM ' +
                objectApiName +
                ' LIMIT ' +
                MAX_RECORDS_PER_SOURCE;
            List<Map<String, Object>> mappedRows = new List<Map<String, Object>>();

            for (
                SObject queriedRow : Database.queryWithBinds(
                    queryText,
                    new Map<String, Object>(),
                    AccessLevel.USER_MODE
                )
            ) {
                Map<String, Object> mappedRow = new Map<String, Object>();

                for (String selectedField : selectedFields) {
                    mappedRow.put(selectedField, queriedRow.get(selectedField));
                }

                mappedRows.add(mappedRow);
            }

            return mappedRows;
        }
    }

    @TestVisible
    private static QueryRowsProvider queryRowsProvider = new DatabaseQueryRowsProvider();

    @TestVisible
    private static Set<String> readableNamedCredentialFields(
        Map<String, Schema.SObjectField> fieldMap,
        Boolean objectReadable
    ) {
        Set<String> names = new Set<String>();
        if (objectReadable != true)
            return names;
        // Describe maps have lowercase keys. Use canonical, readable schema names.
        for (Schema.SObjectField field : fieldMap.values()) {
            Schema.DescribeFieldResult describedField = field.getDescribe();
            if (describedField.isAccessible())
                names.add(describedField.getName());
        }
        return names;
    }

    public class ExternalEndpointScannerException extends Exception {
    }

    public class EndpointRecord {
        public String endpointType;
        public String sourceObjectApiName;
        public String sourceRecordId;
        public String displayName;
        public String rawEndpoint;
        public String status;
        public String authenticationType;
        public String principalType;
        public String externalCredentialName;
        public String sourceClassName;
        public String context;
        public Boolean endpointFieldSelected;
    }

    private class EndpointSummary {
        public Integer namedCredentialCount = 0;
        public Integer externalCredentialCount = 0;
        public Integer remoteSiteCount = 0;
        public Integer corsCount = 0;
        public Integer cspCount = 0;
        public Integer hardCodedCount = 0;
        public Integer nonNamedCredentialEndpointCount = 0;
        public Integer httpEndpointCount = 0;
        public Integer broadOriginOrCspCount = 0;
    }

    private class DetailDisplayContext {
        public Boolean isNamedCredential;
        public Boolean isExternalCredential;
        public Boolean isRemoteSite;
        public Boolean isCors;
        public Boolean isCsp;
        public Boolean isHardCoded;
        public Boolean isNonNamedCredentialEndpoint;
        public Boolean isBroadOriginOrCsp;
        public String displayName;
        public String endpointTypeDisplay;
        public String sourceObjectApiName;
        public String sourceClassDisplay;
        public String redactedEndpoint;
        public String protocol;
        public String endpointFingerprint;
        public String riskLevel;
        public String riskStatus;
        public String riskReason;
        public String recommendation;
        public String evidence;
    }

    private class EndpointCollectionResult {
        public List<EndpointRecord> endpoints = new List<EndpointRecord>();
        public Integer successfulSourceCount = 0;
        public Set<String> successfulSourceObjects = new Set<String>();
        public Integer limitedSourceCount = 0;
        public List<String> coverageNotes = new List<String>();
        public String coverageStatusOverride;
    }

    private class QueryRowsResult {
        public List<Map<String, Object>> rows = new List<Map<String, Object>>();
        public Boolean coverageLimited = false;
        public String coverageNote;
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new ExternalEndpointScannerException(
                'Security Scan Id is required.'
            );
        }

        Security_Scan__c scanRecord = [
            SELECT
                Id,
                ScanDate__c,
                CorrelationId__c,
                SourceOrgId__c,
                SourceOrgName__c,
                EffectiveEvidenceLevel__c
            FROM Security_Scan__c
            WHERE Id = :securityScanId
            WITH USER_MODE
            LIMIT 1
        ];

        Date scanDate = scanRecord.ScanDate__c == null
            ? Date.today()
            : scanRecord.ScanDate__c;
        EndpointCollectionResult collectionResult = getEndpointCollectionResult();
        List<EndpointRecord> endpoints = collectionResult.endpoints;
        EndpointSummary summary = buildSummary(endpoints);
        Map<String, EndpointRecord> endpointsByKey = new Map<String, EndpointRecord>();

        for (EndpointRecord endpoint : endpoints) {
            endpointsByKey.put(buildAssetKey(endpoint), endpoint);
        }

        Map<String, EndpointRecord> retainedInventoryByKey = SecurityObservatoryExposurePolicy.isTopIssues(
                scanRecord.EffectiveEvidenceLevel__c
            )
            ? new Map<String, EndpointRecord>()
            : endpointsByKey;
        Map<String, Security_Asset__c> assetsByKey = upsertAssets(
            retainedInventoryByKey
        );
        Integer sourceRowsUpserted = upsertSources(
            scanRecord,
            retainedInventoryByKey,
            assetsByKey
        );
        Integer metricsInserted = insertMetrics(
            securityScanId,
            scanDate,
            summary,
            collectionResult
        );
        Integer detailRowsInserted = insertDetailRows(
            securityScanId,
            scanDate,
            endpoints,
            collectionResult
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            endpoints,
            collectionResult
        );

        SecurityObservatoryLogger.info(
            'ExternalEndpointScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'External endpoint scanner completed. Endpoints=' +
                endpoints.size() +
                '; CoverageStatus=' +
                getCoverageStatus(collectionResult) +
                '; SourceRowsUpserted=' +
                sourceRowsUpserted +
                '; MetricsInserted=' +
                metricsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    private static EndpointCollectionResult getEndpointCollectionResult() {
        if (
            Test.isRunningTest() &&
            (testEndpointRecords != null ||
            !String.isBlank(testCoverageStatusOverride) ||
            testCoverageNotesOverride != null)
        ) {
            EndpointCollectionResult testResult = new EndpointCollectionResult();
            testResult.endpoints = testEndpointRecords == null
                ? new List<EndpointRecord>()
                : testEndpointRecords;
            testResult.coverageStatusOverride = testCoverageStatusOverride;
            testResult.coverageNotes = testCoverageNotesOverride == null
                ? new List<String>()
                : testCoverageNotesOverride;
            return normaliseCollectionResult(testResult);
        }

        EndpointCollectionResult result = new EndpointCollectionResult();
        result.endpoints.addAll(queryNamedCredentials(result));
        result.endpoints.addAll(queryExternalCredentials(result));
        result.endpoints.addAll(queryRemoteSiteSettings(result));
        result.endpoints.addAll(queryCorsOrigins(result));
        result.endpoints.addAll(queryCspTrustedSites(result));
        result.endpoints.addAll(getHardCodedApexEndpoints());
        return normaliseCollectionResult(result);
    }

    private static List<EndpointRecord> queryNamedCredentials(
        EndpointCollectionResult collectionResult
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        Set<String> fieldNames = getFieldNamesSafely('NamedCredential');

        if (fieldNames.isEmpty()) {
            markLimitedCoverage(
                collectionResult,
                'Named Credential endpoint metadata was not visible safely, so external endpoint coverage remained limited for this scan.'
            );
            return new List<EndpointRecord>();
        }

        addFieldIfAvailable(selectedFields, fieldNames, 'MasterLabel');
        addFieldIfAvailable(selectedFields, fieldNames, 'DeveloperName');
        addFieldIfAvailable(selectedFields, fieldNames, 'Name');
        addFieldIfAvailable(selectedFields, fieldNames, 'Endpoint');
        addFieldIfAvailable(selectedFields, fieldNames, 'Url');
        addFieldIfAvailable(
            selectedFields,
            fieldNames,
            'AuthenticationProtocol'
        );
        addFieldIfAvailable(selectedFields, fieldNames, 'AuthProtocol');
        addFieldIfAvailable(selectedFields, fieldNames, 'PrincipalType');
        addFieldIfAvailable(selectedFields, fieldNames, 'ExternalCredential');
        addFieldIfAvailable(
            selectedFields,
            fieldNames,
            'ExternalCredentialName'
        );

        List<EndpointRecord> endpoints = new List<EndpointRecord>();
        QueryRowsResult queryResult = queryRows(
            'NamedCredential',
            'Named Credential endpoint inventory',
            selectedFields
        );

        if (queryResult.coverageLimited) {
            markLimitedCoverage(collectionResult, queryResult.coverageNote);
            return endpoints;
        }

        markSuccessfulSource(collectionResult, 'NamedCredential');

        for (Map<String, Object> row : queryResult.rows) {
            EndpointRecord endpoint = new EndpointRecord();
            endpoint.endpointType = 'Named Credential';
            endpoint.sourceObjectApiName = 'NamedCredential';
            endpoint.sourceRecordId = readString(row, 'Id');
            endpoint.displayName = firstNonBlank(
                readString(row, 'MasterLabel'),
                readString(row, 'DeveloperName'),
                readString(row, 'Name'),
                'Name unavailable'
            );
            endpoint.rawEndpoint = firstNonBlank(
                readString(row, 'Endpoint'),
                readString(row, 'Url'),
                null,
                null
            );
            endpoint.authenticationType = firstNonBlank(
                readString(row, 'AuthenticationProtocol'),
                readString(row, 'AuthProtocol'),
                null,
                null
            );
            endpoint.principalType = readString(row, 'PrincipalType');
            endpoint.externalCredentialName = firstNonBlank(
                readString(row, 'ExternalCredential'),
                readString(row, 'ExternalCredentialName'),
                null,
                null
            );
            endpoint.endpointFieldSelected =
                selectedFields.contains('Endpoint') ||
                selectedFields.contains('Url');
            // Inventory does not test authentication, enablement or callout success.
            endpoint.status = 'Unknown';
            endpoints.add(endpoint);
        }

        Boolean incompleteNamedCredential = false;
        for (EndpointRecord endpoint : endpoints) {
            if (
                endpoint.displayName == 'Name unavailable' ||
                String.isBlank(endpoint.rawEndpoint)
            ) {
                incompleteNamedCredential = true;
            }
        }
        if (incompleteNamedCredential) {
            markLimitedCoverage(
                collectionResult,
                'Named Credential count was observed, but readable identity or endpoint values were not returned for every row. Endpoint configuration and credential usability are not assessed.'
            );
        }

        return endpoints;
    }

    private static List<EndpointRecord> queryExternalCredentials(
        EndpointCollectionResult collectionResult
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        Set<String> fieldNames = getFieldNamesSafely('ExternalCredential');

        if (fieldNames.isEmpty()) {
            markLimitedCoverage(
                collectionResult,
                'External Credential endpoint metadata was not visible safely, so external endpoint coverage remained limited for this scan.'
            );
            return new List<EndpointRecord>();
        }

        addFieldIfAvailable(selectedFields, fieldNames, 'MasterLabel');
        addFieldIfAvailable(selectedFields, fieldNames, 'DeveloperName');
        addFieldIfAvailable(
            selectedFields,
            fieldNames,
            'AuthenticationProtocol'
        );
        addFieldIfAvailable(selectedFields, fieldNames, 'AuthProtocol');
        addFieldIfAvailable(selectedFields, fieldNames, 'Status');

        List<EndpointRecord> endpoints = new List<EndpointRecord>();
        QueryRowsResult queryResult = queryRows(
            'ExternalCredential',
            'External Credential inventory',
            selectedFields
        );

        if (queryResult.coverageLimited) {
            markLimitedCoverage(collectionResult, queryResult.coverageNote);
            return endpoints;
        }

        markSuccessfulSource(collectionResult, 'ExternalCredential');

        for (Map<String, Object> row : queryResult.rows) {
            EndpointRecord endpoint = new EndpointRecord();
            endpoint.endpointType = 'External Credential';
            endpoint.sourceObjectApiName = 'ExternalCredential';
            endpoint.sourceRecordId = readString(row, 'Id');
            endpoint.displayName = firstNonBlank(
                readString(row, 'MasterLabel'),
                readString(row, 'DeveloperName'),
                null,
                'Unnamed External Credential'
            );
            endpoint.authenticationType = firstNonBlank(
                readString(row, 'AuthenticationProtocol'),
                readString(row, 'AuthProtocol'),
                null,
                null
            );
            endpoint.status = firstNonBlank(
                readString(row, 'Status'),
                null,
                null,
                'Configured'
            );
            endpoints.add(endpoint);
        }

        return endpoints;
    }

    private static List<EndpointRecord> queryRemoteSiteSettings(
        EndpointCollectionResult collectionResult
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        Set<String> fieldNames = getFieldNamesSafely('RemoteProxy');

        if (fieldNames.isEmpty()) {
            markLimitedCoverage(
                collectionResult,
                'Remote Site Setting endpoint metadata was not visible safely, so external endpoint coverage remained limited for this scan.'
            );
            return new List<EndpointRecord>();
        }

        addFieldIfAvailable(selectedFields, fieldNames, 'SiteName');
        addFieldIfAvailable(selectedFields, fieldNames, 'DeveloperName');
        addFieldIfAvailable(selectedFields, fieldNames, 'EndpointUrl');
        addFieldIfAvailable(selectedFields, fieldNames, 'IsActive');

        List<EndpointRecord> endpoints = new List<EndpointRecord>();
        QueryRowsResult queryResult = queryRows(
            'RemoteProxy',
            'Remote Site Setting inventory',
            selectedFields
        );

        if (queryResult.coverageLimited) {
            markLimitedCoverage(collectionResult, queryResult.coverageNote);
            return endpoints;
        }

        markSuccessfulSource(collectionResult, 'RemoteProxy');

        for (Map<String, Object> row : queryResult.rows) {
            EndpointRecord endpoint = new EndpointRecord();
            endpoint.endpointType = 'Remote Site Setting';
            endpoint.sourceObjectApiName = 'RemoteProxy';
            endpoint.sourceRecordId = readString(row, 'Id');
            endpoint.displayName = firstNonBlank(
                readString(row, 'SiteName'),
                readString(row, 'DeveloperName'),
                null,
                'Unnamed Remote Site Setting'
            );
            endpoint.rawEndpoint = readString(row, 'EndpointUrl');
            endpoint.status = readBoolean(row, 'IsActive') == false
                ? 'Inactive'
                : 'Active';
            endpoints.add(endpoint);
        }

        return endpoints;
    }

    private static List<EndpointRecord> queryCorsOrigins(
        EndpointCollectionResult collectionResult
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        Set<String> fieldNames = getFieldNamesSafely('CorsWhitelistEntry');

        if (fieldNames.isEmpty()) {
            markLimitedCoverage(
                collectionResult,
                'Cross-Origin Resource Sharing origin metadata was not visible safely, so external endpoint coverage remained limited for this scan.'
            );
            return new List<EndpointRecord>();
        }

        addFieldIfAvailable(selectedFields, fieldNames, 'DeveloperName');
        addFieldIfAvailable(selectedFields, fieldNames, 'UrlPattern');

        List<EndpointRecord> endpoints = new List<EndpointRecord>();
        QueryRowsResult queryResult = queryRows(
            'CorsWhitelistEntry',
            'Cross-Origin Resource Sharing origin inventory',
            selectedFields
        );

        if (queryResult.coverageLimited) {
            markLimitedCoverage(collectionResult, queryResult.coverageNote);
            return endpoints;
        }

        markSuccessfulSource(collectionResult, 'CorsWhitelistEntry');

        for (Map<String, Object> row : queryResult.rows) {
            EndpointRecord endpoint = new EndpointRecord();
            endpoint.endpointType = 'Cross-Origin Resource Sharing Origin';
            endpoint.sourceObjectApiName = 'CorsWhitelistEntry';
            endpoint.sourceRecordId = readString(row, 'Id');
            endpoint.displayName = firstNonBlank(
                readString(row, 'DeveloperName'),
                readString(row, 'UrlPattern'),
                null,
                'Unnamed Cross-Origin Resource Sharing Origin'
            );
            endpoint.rawEndpoint = readString(row, 'UrlPattern');
            endpoint.status = 'Active';
            endpoints.add(endpoint);
        }

        return endpoints;
    }

    private static List<EndpointRecord> queryCspTrustedSites(
        EndpointCollectionResult collectionResult
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        Set<String> fieldNames = getFieldNamesSafely('CspTrustedSite');

        if (fieldNames.isEmpty()) {
            markLimitedCoverage(
                collectionResult,
                'Content Security Policy trusted site metadata was not visible safely, so external endpoint coverage remained limited for this scan.'
            );
            return new List<EndpointRecord>();
        }

        addFieldIfAvailable(selectedFields, fieldNames, 'DeveloperName');
        addFieldIfAvailable(selectedFields, fieldNames, 'EndpointUrl');
        addFieldIfAvailable(selectedFields, fieldNames, 'IsActive');
        addFieldIfAvailable(selectedFields, fieldNames, 'Context');

        List<EndpointRecord> endpoints = new List<EndpointRecord>();
        QueryRowsResult queryResult = queryRows(
            'CspTrustedSite',
            'Content Security Policy trusted site inventory',
            selectedFields
        );

        if (queryResult.coverageLimited) {
            markLimitedCoverage(collectionResult, queryResult.coverageNote);
            return endpoints;
        }

        markSuccessfulSource(collectionResult, 'CspTrustedSite');

        for (Map<String, Object> row : queryResult.rows) {
            EndpointRecord endpoint = new EndpointRecord();
            endpoint.endpointType = 'Content Security Policy Trusted Site';
            endpoint.sourceObjectApiName = 'CspTrustedSite';
            endpoint.sourceRecordId = readString(row, 'Id');
            endpoint.displayName = firstNonBlank(
                readString(row, 'DeveloperName'),
                readString(row, 'EndpointUrl'),
                null,
                'Unnamed Content Security Policy Trusted Site'
            );
            endpoint.rawEndpoint = readString(row, 'EndpointUrl');
            endpoint.status = readBoolean(row, 'IsActive') == false
                ? 'Inactive'
                : 'Active';
            endpoint.context = readString(row, 'Context');
            endpoints.add(endpoint);
        }

        return endpoints;
    }

    private static List<EndpointRecord> getHardCodedApexEndpoints() {
        // Apex cannot read local source files at runtime; tests feed this seam until a build-time source inventory exists.
        return new List<EndpointRecord>();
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

    private static QueryRowsResult queryRows(
        String objectApiName,
        String sourceLabel,
        List<String> selectedFields
    ) {
        QueryRowsResult result = new QueryRowsResult();

        try {
            result.rows = queryRowsProvider.queryRows(
                objectApiName,
                selectedFields
            );
        } catch (Exception ex) {
            result.coverageLimited = true;
            result.coverageNote =
                sourceLabel +
                ' could not be queried safely, so external endpoint coverage remained limited for this scan.';
        }

        return result;
    }

    private static Set<String> getFieldNamesSafely(String objectApiName) {
        try {
            Set<String> fieldNames = queryRowsProvider.getFieldNames(
                objectApiName
            );
            return fieldNames == null ? new Set<String>() : fieldNames;
        } catch (Exception ignoredException) {
            return new Set<String>();
        }
    }

    private static void addFieldIfAvailable(
        List<String> selectedFields,
        Set<String> fieldNames,
        String fieldName
    ) {
        if (fieldNames.contains(fieldName)) {
            selectedFields.add(fieldName);
        }
    }

    private static EndpointSummary buildSummary(
        List<EndpointRecord> endpoints
    ) {
        EndpointSummary summary = new EndpointSummary();

        for (EndpointRecord endpoint : endpoints) {
            if (isNamedCredential(endpoint)) {
                summary.namedCredentialCount++;
            } else if (isExternalCredential(endpoint)) {
                summary.externalCredentialCount++;
            } else if (isRemoteSite(endpoint)) {
                summary.remoteSiteCount++;
            } else if (isCors(endpoint)) {
                summary.corsCount++;
            } else if (isCsp(endpoint)) {
                summary.cspCount++;
            } else if (isHardCoded(endpoint)) {
                summary.hardCodedCount++;
            }

            if (isNonNamedCredentialEndpoint(endpoint)) {
                summary.nonNamedCredentialEndpointCount++;
            }

            if (isHttpEndpoint(endpoint)) {
                summary.httpEndpointCount++;
            }

            if (isBroadOriginOrCsp(endpoint)) {
                summary.broadOriginOrCspCount++;
            }
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        EndpointSummary summary,
        EndpointCollectionResult collectionResult
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                NAMED_CREDENTIAL_METRIC_KEY,
                'Named Credentials',
                summary.namedCredentialCount,
                getInfoSeverity(summary.namedCredentialCount),
                100
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXTERNAL_CREDENTIAL_METRIC_KEY,
                'External Credentials',
                summary.externalCredentialCount,
                getInfoSeverity(summary.externalCredentialCount),
                101
            ),
            buildMetric(
                securityScanId,
                scanDate,
                REMOTE_SITE_METRIC_KEY,
                'Remote Site Settings',
                summary.remoteSiteCount,
                summary.remoteSiteCount > 0 ? 'Medium' : 'None',
                102
            ),
            buildMetric(
                securityScanId,
                scanDate,
                CORS_METRIC_KEY,
                'Cross-Origin Resource Sharing Origins',
                summary.corsCount,
                getInfoSeverity(summary.corsCount),
                103
            ),
            buildMetric(
                securityScanId,
                scanDate,
                CSP_METRIC_KEY,
                'Content Security Policy Trusted Sites',
                summary.cspCount,
                getInfoSeverity(summary.cspCount),
                104
            ),
            buildMetric(
                securityScanId,
                scanDate,
                HARD_CODED_METRIC_KEY,
                'Hard-Coded Apex Endpoints',
                summary.hardCodedCount,
                summary.hardCodedCount > 0 ? 'High' : 'None',
                105
            ),
            buildMetric(
                securityScanId,
                scanDate,
                NON_NAMED_ENDPOINT_METRIC_KEY,
                'External Endpoints Outside Named Credentials',
                summary.nonNamedCredentialEndpointCount,
                summary.nonNamedCredentialEndpointCount > 0 ? 'Medium' : 'None',
                106
            ),
            buildMetric(
                securityScanId,
                scanDate,
                HTTP_ENDPOINT_METRIC_KEY,
                'HTTP External Endpoints',
                summary.httpEndpointCount,
                summary.httpEndpointCount > 0 ? 'High' : 'None',
                107
            ),
            buildMetric(
                securityScanId,
                scanDate,
                BROAD_ORIGIN_METRIC_KEY,
                'Broad Cross-Origin Resource Sharing or Content Security Policy Entries',
                summary.broadOriginOrCspCount,
                summary.broadOriginOrCspCount > 0 ? 'Medium' : 'None',
                108
            )
        };

        if (hasLimitedCoverage(collectionResult)) {
            List<Security_Metric__c> filteredMetrics = new List<Security_Metric__c>();

            for (Security_Metric__c metric : metrics) {
                if (
                    metric.NumberValue__c != null &&
                    metric.NumberValue__c > 0
                ) {
                    filteredMetrics.add(metric);
                } else if (
                    isConfirmedEmptyEndpointMetric(metric, collectionResult)
                ) {
                    filteredMetrics.add(metric);
                }
            }

            metrics = filteredMetrics;
        }

        if (metrics.isEmpty()) {
            return 0;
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
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = securityScanId;
        metric.ScanDate__c = scanDate;
        metric.Section__c = SECTION;
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = metricLabel;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = value;
        metric.Severity__c = severity;
        metric.DisplayOrder__c = displayOrder;
        metric.Evidence__c = 'External endpoint governance inventory generated from safe endpoint metadata. Query strings, fragments, embedded credentials, secrets and token-like values are not stored.';
        metric.Recommendation__c = 'Review external endpoint governance manually. This recommendation is advisory; the Observatory does not change org configuration.';
        return metric;
    }

    private static Map<String, Security_Asset__c> upsertAssets(
        Map<String, EndpointRecord> endpointsByKey
    ) {
        Map<String, Security_Asset__c> refreshedAssetsByKey = new Map<String, Security_Asset__c>();

        if (endpointsByKey.isEmpty()) {
            return refreshedAssetsByKey;
        }

        Map<String, Security_Asset__c> existingAssetsByKey = new Map<String, Security_Asset__c>();

        for (Security_Asset__c asset : [
            SELECT Id, AssetKey__c
            FROM Security_Asset__c
            WHERE AssetKey__c IN :endpointsByKey.keySet()
            WITH USER_MODE
        ]) {
            existingAssetsByKey.put(asset.AssetKey__c, asset);
        }

        List<Security_Asset__c> assetsToInsert = new List<Security_Asset__c>();
        List<Security_Asset__c> assetsToUpdate = new List<Security_Asset__c>();

        for (String assetKey : endpointsByKey.keySet()) {
            EndpointRecord endpoint = endpointsByKey.get(assetKey);
            Security_Asset__c asset = existingAssetsByKey.get(assetKey);

            if (asset == null) {
                asset = new Security_Asset__c();
                asset.AssetKey__c = assetKey;
                assetsToInsert.add(asset);
            } else {
                assetsToUpdate.add(asset);
            }

            asset.Name = getDisplayName(endpoint).left(80);
            asset.AssetType__c = getAssetType(endpoint);
            asset.AssetStatus__c = getAssetStatus(endpoint);
            asset.ExternalSystem__c = 'Salesforce';
            asset.AuthenticationType__c = getAuthenticationPicklistValue(
                endpoint
            );
            asset.RiskLevel__c = getRiskLevel(endpoint);
        }

        if (!assetsToInsert.isEmpty()) {
            Database.insert(assetsToInsert, AccessLevel.USER_MODE);
        }

        if (!assetsToUpdate.isEmpty()) {
            Database.update(assetsToUpdate, AccessLevel.USER_MODE);
        }

        for (Security_Asset__c asset : [
            SELECT Id, Name, AssetKey__c
            FROM Security_Asset__c
            WHERE AssetKey__c IN :endpointsByKey.keySet()
            WITH USER_MODE
        ]) {
            refreshedAssetsByKey.put(asset.AssetKey__c, asset);
        }

        return refreshedAssetsByKey;
    }

    private static Integer upsertSources(
        Security_Scan__c scanRecord,
        Map<String, EndpointRecord> endpointsByKey,
        Map<String, Security_Asset__c> assetsByKey
    ) {
        if (endpointsByKey.isEmpty()) {
            return 0;
        }

        Set<String> sourceKeys = new Set<String>();

        for (EndpointRecord endpoint : endpointsByKey.values()) {
            sourceKeys.add(buildSourceKey(scanRecord, endpoint));
        }

        Map<String, Security_Asset_Source__c> existingSourcesByKey = new Map<String, Security_Asset_Source__c>();

        for (Security_Asset_Source__c source : [
            SELECT Id, AssetSourceKey__c
            FROM Security_Asset_Source__c
            WHERE AssetSourceKey__c IN :sourceKeys
            WITH USER_MODE
        ]) {
            existingSourcesByKey.put(source.AssetSourceKey__c, source);
        }

        List<Security_Asset_Source__c> sourcesToInsert = new List<Security_Asset_Source__c>();
        List<Security_Asset_Source__c> sourcesToUpdate = new List<Security_Asset_Source__c>();

        for (String assetKey : endpointsByKey.keySet()) {
            EndpointRecord endpoint = endpointsByKey.get(assetKey);
            String sourceKey = buildSourceKey(scanRecord, endpoint);
            Security_Asset_Source__c source = existingSourcesByKey.get(
                sourceKey
            );

            if (source == null) {
                source = new Security_Asset_Source__c();
                source.AssetSourceKey__c = sourceKey;
                sourcesToInsert.add(source);
            } else {
                sourcesToUpdate.add(source);
            }

            Security_Asset__c asset = assetsByKey.get(assetKey);
            source.SecurityAsset__c = asset == null ? null : asset.Id;
            source.SourceOrgId__c = String.isBlank(scanRecord.SourceOrgId__c)
                ? UserInfo.getOrganizationId()
                : scanRecord.SourceOrgId__c;
            source.SourceOrgName__c = String.isBlank(
                    scanRecord.SourceOrgName__c
                )
                ? 'Current Salesforce Org'
                : scanRecord.SourceOrgName__c;
            source.SourceOrgType__c = 'Sandbox';
            source.SourceType__c = getSourceType(endpoint);
            source.SourceObjectApiName__c = getSourceObjectApiName(endpoint);
            source.SourceRecordId__c = getSafeSourceRecordId(endpoint);
            source.SourceRecordName__c = getDisplayName(endpoint);
            source.SourceStatus__c = getAssetStatus(endpoint);
            source.FirstSeenAt__c = System.now();
            source.LastSeenAt__c = System.now();
            source.LastChangedAt__c = System.now();
            source.SnapshotHash__c = buildSnapshotHash(endpoint);
            source.Evidence__c = buildEvidence(endpoint);
            source.RetainUntil__c = Date.today().addDays(365);
        }

        if (!sourcesToInsert.isEmpty()) {
            Database.insert(sourcesToInsert, AccessLevel.USER_MODE);
        }

        if (!sourcesToUpdate.isEmpty()) {
            Database.update(sourcesToUpdate, AccessLevel.USER_MODE);
        }

        return sourcesToInsert.size() + sourcesToUpdate.size();
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        List<EndpointRecord> endpoints,
        EndpointCollectionResult collectionResult
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();

        for (EndpointRecord endpoint : endpoints) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            DetailDisplayContext display = buildDetailDisplayContext(endpoint);
            addInventoryDetail(details, securityScanId, display);

            if (display.isNonNamedCredentialEndpoint) {
                addDetail(
                    details,
                    securityScanId,
                    display,
                    NON_NAMED_ENDPOINT_METRIC_KEY,
                    'External Endpoint Outside Named Credential',
                    getFindingKeyForMetric(
                        display,
                        NON_NAMED_ENDPOINT_METRIC_KEY,
                        scanDate
                    )
                );
            }

            if (display.protocol == 'HTTP') {
                addDetail(
                    details,
                    securityScanId,
                    display,
                    HTTP_ENDPOINT_METRIC_KEY,
                    'HTTP External Endpoint',
                    buildFindingKey(HTTP_RULE_KEY, display.endpointFingerprint)
                );
            }

            if (display.isBroadOriginOrCsp) {
                addDetail(
                    details,
                    securityScanId,
                    display,
                    BROAD_ORIGIN_METRIC_KEY,
                    'Broad Cross-Origin Resource Sharing or Content Security Policy Entry',
                    buildFindingKey(BROAD_ORIGIN_RULE_KEY, display.endpointFingerprint)
                );
            }
        }

        addCoverageDetailIfNeeded(details, securityScanId, collectionResult);

        details = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            details
        );
        if (!details.isEmpty()) {
            Database.insert(details, AccessLevel.USER_MODE);
        }

        return details.size();
    }

    private static void addInventoryDetail(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        DetailDisplayContext display
    ) {
        if (display.isNamedCredential) {
            addDetail(
                details,
                securityScanId,
                display,
                NAMED_CREDENTIAL_METRIC_KEY,
                'Named Credential Endpoint',
                null
            );
        } else if (display.isExternalCredential) {
            addDetail(
                details,
                securityScanId,
                display,
                EXTERNAL_CREDENTIAL_METRIC_KEY,
                'External Credential',
                null
            );
        } else if (display.isRemoteSite) {
            addDetail(
                details,
                securityScanId,
                display,
                REMOTE_SITE_METRIC_KEY,
                'Remote Site Setting Endpoint',
                buildFindingKey(REMOTE_SITE_RULE_KEY, display.endpointFingerprint)
            );
        } else if (display.isCors) {
            addDetail(
                details,
                securityScanId,
                display,
                CORS_METRIC_KEY,
                'Cross-Origin Resource Sharing Origin',
                null
            );
        } else if (display.isCsp) {
            addDetail(
                details,
                securityScanId,
                display,
                CSP_METRIC_KEY,
                'Content Security Policy Trusted Site',
                null
            );
        } else if (display.isHardCoded) {
            addDetail(
                details,
                securityScanId,
                display,
                HARD_CODED_METRIC_KEY,
                'Hard-Coded Apex Endpoint',
                buildFindingKey(HARD_CODED_RULE_KEY, display.endpointFingerprint)
            );
        }
    }

    private static void addDetail(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        DetailDisplayContext display,
        String metricKey,
        String detailType,
        String findingKey
    ) {
        if (details.size() >= MAX_DETAIL_ROWS) {
            return;
        }

        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildDetailKey(
            securityScanId,
            metricKey,
            detailType,
            display.endpointFingerprint
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = detailType;
        detail.SubjectName__c = display.displayName;
        detail.SubjectUsername__c = display.redactedEndpoint;
        detail.SourceObjectApiName__c = display.sourceObjectApiName;
        detail.SourceRecordName__c = display.displayName;
        detail.Status__c = display.riskStatus;
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Application__c = display.riskReason;
        detail.Platform__c = display.protocol;
        detail.LoginType__c = display.sourceClassDisplay;
        detail.ApiType__c = display.endpointTypeDisplay;
        detail.RiskLevel__c = display.riskLevel;
        detail.Evidence__c = display.evidence;
        detail.Recommendation__c = display.recommendation;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        details.add(detail);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        List<EndpointRecord> endpoints,
        EndpointCollectionResult collectionResult
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        for (EndpointRecord endpoint : endpoints) {
            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            if (isHardCoded(endpoint)) {
                findings.add(
                    buildFinding(
                        securityScanId,
                        scanDate,
                        endpoint,
                        HARD_CODED_RULE_KEY,
                        'Hard-coded Apex external endpoint',
                        'High',
                        'Assess whether this endpoint should be governed through a Named Credential and review authentication ownership. This recommendation is advisory; the Observatory does not change org configuration.'
                    )
                );
            }

            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            if (isHttpEndpoint(endpoint)) {
                findings.add(
                    buildFinding(
                        securityScanId,
                        scanDate,
                        endpoint,
                        HTTP_RULE_KEY,
                        'HTTP external endpoint configured',
                        'High',
                        'Assess whether HTTPS is supported for this endpoint and review transport security. This recommendation is advisory; the Observatory does not change org configuration.'
                    )
                );
            }

            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            if (isRemoteSite(endpoint)) {
                findings.add(
                    buildFinding(
                        securityScanId,
                        scanDate,
                        endpoint,
                        REMOTE_SITE_RULE_KEY,
                        'Remote Site Setting endpoint should be reviewed',
                        'Medium',
                        'Review whether this endpoint should be governed through Named Credentials. This recommendation is advisory; the Observatory does not change org configuration.'
                    )
                );
            }

            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            if (isBroadOriginOrCsp(endpoint)) {
                findings.add(
                    buildFinding(
                        securityScanId,
                        scanDate,
                        endpoint,
                        BROAD_ORIGIN_RULE_KEY,
                        'Broad Cross-Origin Resource Sharing or Content Security Policy entry',
                        'Medium',
                        'Review whether the trusted origin is broader than intended. This recommendation is advisory; the Observatory does not change org configuration.'
                    )
                );
            }
        }

        if (
            hasLimitedCoverage(collectionResult) &&
            findings.size() < MAX_FINDINGS
        ) {
            findings.add(
                buildCoverageFinding(securityScanId, scanDate, collectionResult)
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

    private static Security_Finding__c buildCoverageFinding(
        Id securityScanId,
        Date scanDate,
        EndpointCollectionResult collectionResult
    ) {
        String coverageStatus = getCoverageStatus(collectionResult);
        String fingerprint = buildCoverageFingerprint(collectionResult);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = COVERAGE_RULE_KEY + ':' + fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'External endpoint coverage is unavailable'
            : 'External endpoint coverage is partial';
        finding.Category__c = 'Integration';
        finding.Severity__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'High'
            : 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 70
            : 45;
        finding.Evidence__c = buildCoverageEvidence(collectionResult);
        finding.Recommendation__c = getCoverageRecommendation();
        finding.SourceObjectApiName__c = 'ExternalEndpoint';
        finding.SourceRecordName__c = 'External endpoint coverage';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static void addCoverageDetailIfNeeded(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        EndpointCollectionResult collectionResult
    ) {
        if (
            !hasLimitedCoverage(collectionResult) ||
            details.size() >= MAX_DETAIL_ROWS
        ) {
            return;
        }

        String coverageStatus = getCoverageStatus(collectionResult);
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildCoverageDetailKey(
            securityScanId,
            coverageStatus,
            collectionResult
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = COVERAGE_CHECK_METRIC_KEY;
        detail.FindingKey__c =
            COVERAGE_RULE_KEY +
            ':' +
            buildCoverageFingerprint(collectionResult).left(24);
        detail.DetailType__c = 'Source Coverage Check';
        detail.SubjectName__c = 'External endpoints';
        detail.SubjectUsername__c = 'Source coverage';
        detail.SourceObjectApiName__c = 'ExternalEndpoint';
        detail.SourceRecordName__c = 'External endpoint coverage';
        detail.Status__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'Unavailable'
            : 'Partial coverage';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Application__c = getCoverageReasonSummary(collectionResult);
        detail.Platform__c = 'Endpoint metadata';
        detail.LoginType__c = coverageStatus;
        detail.ApiType__c = 'Source coverage limited';
        detail.RiskLevel__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'High'
            : 'Medium';
        detail.Evidence__c = buildCoverageEvidence(collectionResult);
        detail.Recommendation__c = getCoverageRecommendation();
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        details.add(detail);
    }

    private static Security_Finding__c buildFinding(
        Id securityScanId,
        Date scanDate,
        EndpointRecord endpoint,
        String ruleKey,
        String title,
        String severity,
        String recommendation
    ) {
        String fingerprint = buildFindingFingerprint(ruleKey, endpoint);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = ruleKey + ':' + fingerprint.left(24);
        finding.FindingFingerprint__c = fingerprint;
        finding.Title__c = title + ': ' + getDisplayName(endpoint);
        finding.Category__c = getFindingCategory(endpoint);
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = severity == 'High' ? 80 : 50;
        finding.Evidence__c = buildEvidence(endpoint);
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = getSourceObjectApiName(endpoint);
        finding.SourceRecordName__c = getDisplayName(endpoint);
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    @TestVisible
    private static String redactEndpointForDisplay(String rawEndpoint) {
        if (String.isBlank(rawEndpoint)) {
            return 'Endpoint not exposed';
        }

        String candidate = rawEndpoint.trim();
        Integer fragmentIndex = candidate.indexOf('#');

        if (fragmentIndex >= 0) {
            candidate = candidate.substring(0, fragmentIndex);
        }

        Integer queryIndex = candidate.indexOf('?');

        if (queryIndex >= 0) {
            candidate = candidate.substring(0, queryIndex);
        }

        Integer schemeIndex = candidate.indexOf('://');

        if (schemeIndex <= 0) {
            return sanitiseTokenLikeText(candidate.left(255));
        }

        String scheme = candidate.substring(0, schemeIndex).toLowerCase();

        if (scheme != 'http' && scheme != 'https') {
            return 'Unsupported endpoint scheme redacted';
        }

        String remainder = candidate.substring(schemeIndex + 3);
        Integer pathIndex = remainder.indexOf('/');
        String authority = pathIndex >= 0
            ? remainder.substring(0, pathIndex)
            : remainder;
        String path = pathIndex >= 0 ? remainder.substring(pathIndex) : '';
        Integer credentialIndex = authority.lastIndexOf('@');

        if (credentialIndex >= 0) {
            authority = authority.substring(credentialIndex + 1);
        }

        if (String.isBlank(authority)) {
            return 'Invalid endpoint redacted';
        }

        String safePath = sanitisePath(path);
        return SecurityIpAddressSanitizer.redact(
                scheme + '://' + authority + safePath
            )
            .left(255);
    }

    @TestVisible
    private static String describeEndpointForTest(EndpointRecord endpoint) {
        return String.join(
            new List<String>{
                getEndpointTypeDisplay(endpoint),
                getDisplayName(endpoint),
                getRedactedEndpoint(endpoint),
                getProtocol(endpoint),
                getRiskLevel(endpoint),
                getRiskStatus(endpoint),
                buildRiskReason(endpoint),
                getRecommendation(endpoint),
                getSourceClassDisplay(endpoint),
                getAuthenticationPicklistValue(endpoint),
                getAssetType(endpoint),
                getSourceType(endpoint),
                getSourceObjectApiName(endpoint),
                String.valueOf(getSafeSourceRecordId(endpoint)),
                getAssetStatus(endpoint),
                getFindingCategory(endpoint),
                String.valueOf(isNonNamedCredentialEndpoint(endpoint)),
                String.valueOf(isBroadOriginOrCsp(endpoint))
            },
            '|'
        );
    }

    private static String sanitisePath(String path) {
        if (String.isBlank(path) || path == '/') {
            return '';
        }

        List<String> safeSegments = new List<String>();

        for (String segment : path.split('/')) {
            if (String.isBlank(segment)) {
                continue;
            }

            safeSegments.add(
                isSensitiveSegment(segment)
                    ? '[redacted]'
                    : sanitiseTokenLikeText(segment.left(80))
            );
        }

        return safeSegments.isEmpty()
            ? ''
            : '/' + String.join(safeSegments, '/');
    }

    private static Boolean isSensitiveSegment(String segment) {
        String normalised = normalise(segment);
        return normalised.contains('token') ||
            normalised.contains('secret') ||
            normalised.contains('session') ||
            normalised.contains('password') ||
            normalised.contains('passwd') ||
            normalised.contains('apikey') ||
            normalised.contains('api_key') ||
            normalised.contains('clientsecret') ||
            normalised.contains('client_secret');
    }

    private static String sanitiseTokenLikeText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String sanitized = value;
        sanitized = sanitized.replaceAll('(?i)access[_-]?token', '[redacted]');
        sanitized = sanitized.replaceAll('(?i)refresh[_-]?token', '[redacted]');
        sanitized = sanitized.replaceAll('(?i)session[_-]?id', '[redacted]');
        sanitized = sanitized.replaceAll('(?i)client[_-]?secret', '[redacted]');
        sanitized = sanitized.replaceAll('(?i)password', '[redacted]');
        return SecurityIpAddressSanitizer.redact(sanitized);
    }

    private static Boolean isNamedCredential(EndpointRecord endpoint) {
        return endpoint != null && endpoint.endpointType == 'Named Credential';
    }

    private static Boolean isExternalCredential(EndpointRecord endpoint) {
        return endpoint != null &&
            endpoint.endpointType == 'External Credential';
    }

    private static Boolean isRemoteSite(EndpointRecord endpoint) {
        return endpoint != null &&
            endpoint.endpointType == 'Remote Site Setting';
    }

    private static Boolean isCors(EndpointRecord endpoint) {
        return endpoint != null &&
            endpoint.endpointType == 'Cross-Origin Resource Sharing Origin';
    }

    private static Boolean isCsp(EndpointRecord endpoint) {
        return endpoint != null &&
            endpoint.endpointType == 'Content Security Policy Trusted Site';
    }

    private static Boolean isHardCoded(EndpointRecord endpoint) {
        return endpoint != null &&
            endpoint.endpointType == 'Hard-Coded Apex Endpoint';
    }

    private static Boolean isNonNamedCredentialEndpoint(
        EndpointRecord endpoint
    ) {
        return (isRemoteSite(endpoint) ||
            isCors(endpoint) ||
            isCsp(endpoint) ||
            isHardCoded(endpoint)) && !String.isBlank(endpoint.rawEndpoint);
    }

    private static Boolean isHttpEndpoint(EndpointRecord endpoint) {
        return getProtocol(endpoint) == 'HTTP';
    }

    private static Boolean isBroadOriginOrCsp(EndpointRecord endpoint) {
        if (!isCors(endpoint) && !isCsp(endpoint)) {
            return false;
        }

        String rawValue = String.isBlank(endpoint.rawEndpoint)
            ? ''
            : endpoint.rawEndpoint.trim().toLowerCase();
        String safeValue = redactEndpointForDisplay(endpoint.rawEndpoint)
            .toLowerCase();
        return rawValue.contains('*') ||
            safeValue.contains('://*.') ||
            safeValue.endsWith('://*') ||
            safeValue.contains('*.');
    }

    private static String getProtocol(EndpointRecord endpoint) {
        String safeEndpoint = redactEndpointForDisplay(
                endpoint == null ? null : endpoint.rawEndpoint
            )
            .toLowerCase();

        if (safeEndpoint.startsWith('http://')) {
            return 'HTTP';
        }

        if (safeEndpoint.startsWith('https://')) {
            return 'HTTPS';
        }

        return 'Not exposed';
    }

    private static String getRiskLevel(EndpointRecord endpoint) {
        if (isHardCoded(endpoint) || isHttpEndpoint(endpoint)) {
            return 'High';
        }

        if (isRemoteSite(endpoint) || isBroadOriginOrCsp(endpoint)) {
            return 'Medium';
        }

        return 'Info';
    }

    private static String getRiskStatus(EndpointRecord endpoint) {
        String riskLevel = getRiskLevel(endpoint);

        if (riskLevel == 'High') {
            return 'High risk review';
        }

        if (riskLevel == 'Medium') {
            return 'Review required';
        }

        return getAssetStatus(endpoint);
    }

    private static String buildRiskReason(EndpointRecord endpoint) {
        if (isHardCoded(endpoint)) {
            return 'Hard-coded Apex endpoint is not governed by Named Credential metadata.';
        }

        if (isHttpEndpoint(endpoint)) {
            return 'Endpoint uses HTTP instead of HTTPS.';
        }

        if (isRemoteSite(endpoint)) {
            return 'Remote Site Setting should be reviewed for Named Credential governance.';
        }

        if (isBroadOriginOrCsp(endpoint)) {
            return 'Trusted origin contains a broad wildcard pattern.';
        }

        return 'Inventory record for external endpoint governance.';
    }

    private static String getRecommendation(EndpointRecord endpoint) {
        if (isHardCoded(endpoint)) {
            return 'Assess whether this endpoint should be governed through a Named Credential and review authentication ownership. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (isHttpEndpoint(endpoint)) {
            return 'Assess whether HTTPS is supported for this endpoint and review transport security. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (isRemoteSite(endpoint)) {
            return 'Review whether this endpoint should be governed through Named Credentials. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (isBroadOriginOrCsp(endpoint)) {
            return 'Review whether the trusted origin is broader than intended. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        return 'Review this endpoint inventory record manually. This recommendation is advisory; the Observatory does not change org configuration.';
    }

    private static String buildEvidence(EndpointRecord endpoint) {
        return 'EndpointType=' +
            getEndpointTypeDisplay(endpoint) +
            '; Name=' +
            getDisplayName(endpoint) +
            '; Endpoint=' +
            getRedactedEndpoint(endpoint) +
            '; Protocol=' +
            getProtocol(endpoint) +
            '; Status=' +
            getAssetStatus(endpoint) +
            '; Source=' +
            getSourceClassDisplay(endpoint) +
            '; Reason=' +
            buildRiskReason(endpoint) +
            '. Query strings, fragments, embedded credentials, secrets, tokens, passwords, client secrets, certificate bodies, session identifiers and raw credential values are not stored.';
    }

    private static DetailDisplayContext buildDetailDisplayContext(
        EndpointRecord endpoint
    ) {
        DetailDisplayContext display = new DetailDisplayContext();
        String endpointType = endpoint == null ? null : endpoint.endpointType;
        display.isNamedCredential = endpointType == 'Named Credential';
        display.isExternalCredential = endpointType == 'External Credential';
        display.isRemoteSite = endpointType == 'Remote Site Setting';
        display.isCors =
            endpointType == 'Cross-Origin Resource Sharing Origin';
        display.isCsp =
            endpointType == 'Content Security Policy Trusted Site';
        display.isHardCoded = endpointType == 'Hard-Coded Apex Endpoint';
        display.isNonNamedCredentialEndpoint =
            (display.isRemoteSite ||
            display.isCors ||
            display.isCsp ||
            display.isHardCoded) &&
            !String.isBlank(endpoint == null ? null : endpoint.rawEndpoint);
        display.displayName = getDisplayName(endpoint);
        display.endpointTypeDisplay = getEndpointTypeDisplay(endpoint);
        display.sourceObjectApiName = getSourceObjectApiName(endpoint);
        if (endpoint == null) {
            display.sourceClassDisplay = 'ExternalEndpoint';
        } else if (display.isHardCoded) {
            display.sourceClassDisplay = String.isBlank(endpoint.sourceClassName)
                ? 'Apex source not captured'
                : endpoint.sourceClassName.left(255);
        } else if (!String.isBlank(endpoint.context)) {
            display.sourceClassDisplay = endpoint.context.left(255);
        } else if (!String.isBlank(endpoint.externalCredentialName)) {
            display.sourceClassDisplay =
                'External Credential ' +
                endpoint.externalCredentialName.left(200);
        } else {
            display.sourceClassDisplay = display.sourceObjectApiName;
        }

        // Sanitize the endpoint once before assigning any persisted detail
        // fields, then reuse that safe value for all derived display text.
        if (
            display.isNamedCredential &&
            String.isBlank(endpoint == null ? null : endpoint.rawEndpoint)
        ) {
            display.redactedEndpoint = endpoint.endpointFieldSelected == true
                ? 'Endpoint not returned by source'
                : 'Endpoint unavailable or not captured';
        } else {
            display.redactedEndpoint = redactEndpointForDisplay(
                endpoint == null ? null : endpoint.rawEndpoint
            );
        }
        String lowerEndpoint = display.redactedEndpoint.toLowerCase();
        if (lowerEndpoint.startsWith('http://')) {
            display.protocol = 'HTTP';
        } else if (lowerEndpoint.startsWith('https://')) {
            display.protocol = 'HTTPS';
        } else {
            display.protocol = 'Not exposed';
        }

        Boolean isHttp = display.protocol == 'HTTP';
        Boolean isBroadOriginOrCsp = false;
        if (
            (display.isCors || display.isCsp) &&
            !String.isBlank(endpoint.rawEndpoint)
        ) {
            String rawValue = endpoint.rawEndpoint.trim().toLowerCase();
            isBroadOriginOrCsp = rawValue.contains('*') ||
                lowerEndpoint.contains('://*.') ||
                lowerEndpoint.endsWith('://*') ||
                lowerEndpoint.contains('*.');
        }
        display.isBroadOriginOrCsp = isBroadOriginOrCsp;
        display.endpointFingerprint = buildEndpointFingerprint(
            endpoint,
            display.redactedEndpoint,
            display.displayName,
            display.endpointTypeDisplay,
            display.sourceObjectApiName,
            display.sourceClassDisplay
        );

        if (display.isHardCoded || isHttp) {
            display.riskLevel = 'High';
        } else if (display.isRemoteSite || isBroadOriginOrCsp) {
            display.riskLevel = 'Medium';
        } else {
            display.riskLevel = 'Info';
        }
        if (display.riskLevel == 'High') {
            display.riskStatus = 'High risk review';
        } else if (display.riskLevel == 'Medium') {
            display.riskStatus = 'Review required';
        } else {
            display.riskStatus = getAssetStatus(endpoint);
        }

        if (display.isHardCoded) {
            display.riskReason = 'Hard-coded Apex endpoint is not governed by Named Credential metadata.';
            display.recommendation = 'Assess whether this endpoint should be governed through a Named Credential and review authentication ownership. This recommendation is advisory; the Observatory does not change org configuration.';
        } else if (isHttp) {
            display.riskReason = 'Endpoint uses HTTP instead of HTTPS.';
            display.recommendation = 'Assess whether HTTPS is supported for this endpoint and review transport security. This recommendation is advisory; the Observatory does not change org configuration.';
        } else if (display.isRemoteSite) {
            display.riskReason = 'Remote Site Setting should be reviewed for Named Credential governance.';
            display.recommendation = 'Review whether this endpoint should be governed through Named Credentials. This recommendation is advisory; the Observatory does not change org configuration.';
        } else if (isBroadOriginOrCsp) {
            display.riskReason = 'Trusted origin contains a broad wildcard pattern.';
            display.recommendation = 'Review whether the trusted origin is broader than intended. This recommendation is advisory; the Observatory does not change org configuration.';
        } else {
            display.riskReason = 'Inventory record for external endpoint governance.';
            display.recommendation = 'Review this endpoint inventory record manually. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        display.evidence = 'EndpointType=' +
            display.endpointTypeDisplay +
            '; Name=' +
            display.displayName +
            '; Endpoint=' +
            display.redactedEndpoint +
            '; Protocol=' +
            display.protocol +
            '; Status=' +
            getAssetStatus(endpoint) +
            '; Source=' +
            display.sourceClassDisplay +
            '; Reason=' +
            display.riskReason +
            '. Query strings, fragments, embedded credentials, secrets, tokens, passwords, client secrets, certificate bodies, session identifiers and raw credential values are not stored.';
        return display;
    }

    private static String buildCoverageEvidence(
        EndpointCollectionResult collectionResult
    ) {
        String coverageStatus = getCoverageStatus(collectionResult);
        String metricNote = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? ' Zero-value endpoint metrics were not persisted so this scan does not imply a clean endpoint posture.'
            : ' Available endpoint records were preserved, but zero-value endpoint metrics were not treated as clean posture for this incomplete coverage state.';
        return 'External endpoint coverage was ' +
            coverageStatus.toLowerCase() +
            '. CoverageStatus=' +
            coverageStatus +
            '. Reason=' +
            buildCoverageReason(collectionResult) +
            metricNote +
            ' No query strings, fragments, embedded credentials, secrets, tokens, session identifiers, passwords, certificate bodies or raw endpoint-sensitive values are stored.';
    }

    private static String buildCoverageReason(
        EndpointCollectionResult collectionResult
    ) {
        return String.join(
            normaliseCollectionResult(collectionResult).coverageNotes,
            ' '
        );
    }

    private static String getCoverageReasonSummary(
        EndpointCollectionResult collectionResult
    ) {
        return buildCoverageReason(collectionResult).left(255);
    }

    private static String getCoverageRecommendation() {
        return 'Review endpoint source visibility and treat this scan as incomplete until endpoint metadata coverage is restored.';
    }

    private static String buildCoverageFingerprint(
        EndpointCollectionResult collectionResult
    ) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    COVERAGE_RULE_KEY +
                        '|' +
                        getCoverageStatus(collectionResult) +
                        '|' +
                        buildCoverageReason(collectionResult)
                )
            )
        );
    }

    private static String buildCoverageDetailKey(
        Id securityScanId,
        String coverageStatus,
        EndpointCollectionResult collectionResult
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            COVERAGE_CHECK_METRIC_KEY +
            '|' +
            coverageStatus +
            '|' +
            buildCoverageReason(collectionResult);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            COVERAGE_CHECK_METRIC_KEY +
            ':' +
            digest.left(24);
    }

    private static String getDisplayName(EndpointRecord endpoint) {
        return String.isBlank(endpoint == null ? null : endpoint.displayName)
            ? getEndpointTypeDisplay(endpoint)
            : endpoint.displayName.left(255);
    }

    private static String getEndpointTypeDisplay(EndpointRecord endpoint) {
        return String.isBlank(endpoint == null ? null : endpoint.endpointType)
            ? 'External Endpoint'
            : endpoint.endpointType.left(255);
    }

    private static String getRedactedEndpoint(EndpointRecord endpoint) {
        if (
            isNamedCredential(endpoint) && String.isBlank(endpoint.rawEndpoint)
        ) {
            return endpoint.endpointFieldSelected == true
                ? 'Endpoint not returned by source'
                : 'Endpoint unavailable or not captured';
        }
        return redactEndpointForDisplay(
            endpoint == null ? null : endpoint.rawEndpoint
        );
    }

    private static String getSourceClassDisplay(EndpointRecord endpoint) {
        if (endpoint == null) {
            return 'ExternalEndpoint';
        }

        if (isHardCoded(endpoint)) {
            return String.isBlank(endpoint.sourceClassName)
                ? 'Apex source not captured'
                : endpoint.sourceClassName.left(255);
        }

        if (!String.isBlank(endpoint.context)) {
            return endpoint.context.left(255);
        }

        if (!String.isBlank(endpoint.externalCredentialName)) {
            return 'External Credential ' +
                endpoint.externalCredentialName.left(200);
        }

        return getSourceObjectApiName(endpoint);
    }

    private static String getAuthenticationDisplay(EndpointRecord endpoint) {
        return firstNonBlank(
                endpoint == null ? null : endpoint.authenticationType,
                endpoint == null ? null : endpoint.principalType,
                null,
                'Not captured'
            )
            .left(255);
    }

    private static String getAuthenticationPicklistValue(
        EndpointRecord endpoint
    ) {
        String authenticationDisplay = normalise(
            getAuthenticationDisplay(endpoint)
        );

        if (authenticationDisplay.contains('oauth')) {
            return 'OAuth 2.0';
        }

        if (authenticationDisplay.contains('jwt')) {
            return 'JWT Bearer';
        }

        if (authenticationDisplay.contains('named principal')) {
            return 'Named Principal';
        }

        if (authenticationDisplay.contains('per user')) {
            return 'Per User';
        }

        if (authenticationDisplay.contains('certificate')) {
            return 'Certificate';
        }

        if (
            authenticationDisplay.contains('username') ||
            authenticationDisplay.contains('password')
        ) {
            return 'Username Password';
        }

        if (authenticationDisplay.contains('anonymous')) {
            return 'Anonymous';
        }

        return 'Unknown';
    }

    private static String getAssetType(EndpointRecord endpoint) {
        if (isNamedCredential(endpoint)) {
            return 'Named Credential';
        }

        if (isExternalCredential(endpoint)) {
            return 'External Credential';
        }

        return 'Integration';
    }

    private static String getSourceType(EndpointRecord endpoint) {
        if (isNamedCredential(endpoint)) {
            return 'Named Credential';
        }

        if (isExternalCredential(endpoint)) {
            return 'External Credential';
        }

        return 'Network';
    }

    private static String getSourceObjectApiName(EndpointRecord endpoint) {
        return String.isBlank(
                endpoint == null ? null : endpoint.sourceObjectApiName
            )
            ? 'ExternalEndpoint'
            : endpoint.sourceObjectApiName.left(80);
    }

    private static String getSafeSourceRecordId(EndpointRecord endpoint) {
        if (isHardCoded(endpoint)) {
            return null;
        }

        return String.isBlank(endpoint == null ? null : endpoint.sourceRecordId)
            ? null
            : endpoint.sourceRecordId.left(255);
    }

    private static String getAssetStatus(EndpointRecord endpoint) {
        String status = String.isBlank(
                endpoint == null ? null : endpoint.status
            )
            ? 'Unknown'
            : endpoint.status;
        String normalised = normalise(status);

        if (normalised == 'active' || normalised == 'configured') {
            return 'Active';
        }

        if (normalised == 'inactive' || normalised == 'disabled') {
            return 'Inactive';
        }

        return 'Unknown';
    }

    private static String getFindingCategory(EndpointRecord endpoint) {
        if (isNamedCredential(endpoint)) {
            return 'Named Credential';
        }

        if (isExternalCredential(endpoint)) {
            return 'External Credential';
        }

        if (isHardCoded(endpoint)) {
            return 'Apex';
        }

        return 'Integration';
    }

    private static String getInfoSeverity(Integer value) {
        return value == null || value == 0 ? 'None' : 'Info';
    }

    private static Boolean hasLimitedCoverage(
        EndpointCollectionResult collectionResult
    ) {
        String coverageStatus = getCoverageStatus(collectionResult);
        return coverageStatus == COVERAGE_STATUS_PARTIAL ||
            coverageStatus == COVERAGE_STATUS_UNAVAILABLE;
    }

    private static String getCoverageStatus(
        EndpointCollectionResult collectionResult
    ) {
        return resolveCoverageStatus(
            normaliseCollectionResult(collectionResult)
        );
    }

    private static String resolveCoverageStatus(
        EndpointCollectionResult collectionResult
    ) {
        EndpointCollectionResult safeResult = collectionResult == null
            ? new EndpointCollectionResult()
            : collectionResult;

        if (safeResult.coverageStatusOverride == COVERAGE_STATUS_PARTIAL) {
            return COVERAGE_STATUS_PARTIAL;
        }

        if (safeResult.coverageStatusOverride == COVERAGE_STATUS_UNAVAILABLE) {
            return COVERAGE_STATUS_UNAVAILABLE;
        }

        if (safeResult.limitedSourceCount <= 0) {
            return COVERAGE_STATUS_AVAILABLE;
        }

        if (
            safeResult.successfulSourceCount <= 0 &&
            safeResult.endpoints.isEmpty()
        ) {
            return COVERAGE_STATUS_UNAVAILABLE;
        }

        return COVERAGE_STATUS_PARTIAL;
    }

    private static EndpointCollectionResult normaliseCollectionResult(
        EndpointCollectionResult collectionResult
    ) {
        EndpointCollectionResult result = collectionResult == null
            ? new EndpointCollectionResult()
            : collectionResult;

        if (result.endpoints == null) {
            result.endpoints = new List<EndpointRecord>();
        }

        if (result.coverageNotes == null) {
            result.coverageNotes = new List<String>();
        }

        if (result.coverageNotes.isEmpty()) {
            String coverageStatus = resolveCoverageStatus(result);

            if (coverageStatus == COVERAGE_STATUS_PARTIAL) {
                result.coverageNotes.add(
                    'External endpoint source coverage was incomplete.'
                );
            } else if (coverageStatus == COVERAGE_STATUS_UNAVAILABLE) {
                result.coverageNotes.add(
                    'External endpoint source coverage was unavailable.'
                );
            }
        }

        return result;
    }

    private static void markSuccessfulSource(
        EndpointCollectionResult collectionResult,
        String sourceObjectApiName
    ) {
        if (collectionResult == null) {
            return;
        }

        collectionResult.successfulSourceCount++;
        collectionResult.successfulSourceObjects.add(sourceObjectApiName);
    }

    private static Boolean isConfirmedEmptyEndpointMetric(
        Security_Metric__c metric,
        EndpointCollectionResult collectionResult
    ) {
        if (
            metric == null ||
            metric.NumberValue__c != 0 ||
            collectionResult == null
        ) {
            return false;
        }

        Map<String, String> sourceObjectByMetricKey = new Map<String, String>{
            REMOTE_SITE_METRIC_KEY => 'RemoteProxy',
            CORS_METRIC_KEY => 'CorsWhitelistEntry',
            CSP_METRIC_KEY => 'CspTrustedSite'
        };
        String sourceObjectApiName = sourceObjectByMetricKey.get(
            metric.MetricKey__c
        );
        return sourceObjectApiName != null &&
            collectionResult.successfulSourceObjects.contains(
                sourceObjectApiName
            );
    }

    private static void markLimitedCoverage(
        EndpointCollectionResult collectionResult,
        String coverageNote
    ) {
        if (collectionResult == null) {
            return;
        }

        collectionResult.limitedSourceCount++;

        if (
            !String.isBlank(coverageNote) &&
            !collectionResult.coverageNotes.contains(coverageNote)
        ) {
            collectionResult.coverageNotes.add(coverageNote);
        }
    }

    private static String getFindingKeyForMetric(
        DetailDisplayContext display,
        String metricKey,
        Date scanDate
    ) {
        if (
            metricKey == NON_NAMED_ENDPOINT_METRIC_KEY && display.isRemoteSite
        ) {
            return buildFindingKey(
                REMOTE_SITE_RULE_KEY,
                display.endpointFingerprint
            );
        }

        if (
            metricKey == NON_NAMED_ENDPOINT_METRIC_KEY && display.isHardCoded
        ) {
            return buildFindingKey(
                HARD_CODED_RULE_KEY,
                display.endpointFingerprint
            );
        }

        return null;
    }

    private static String buildAssetKey(EndpointRecord endpoint) {
        return 'ExternalEndpoint:' +
            buildEndpointFingerprint(endpoint).left(40);
    }

    private static String buildSourceKey(
        Security_Scan__c scanRecord,
        EndpointRecord endpoint
    ) {
        String orgId = String.isBlank(scanRecord.SourceOrgId__c)
            ? UserInfo.getOrganizationId()
            : scanRecord.SourceOrgId__c;
        return orgId +
            '|' +
            getSourceObjectApiName(endpoint) +
            '|' +
            buildEndpointFingerprint(endpoint).left(40);
    }

    private static String buildSnapshotHash(EndpointRecord endpoint) {
        return buildEndpointFingerprint(endpoint);
    }

    private static String buildFindingKey(
        String ruleKey,
        EndpointRecord endpoint,
        Date scanDate
    ) {
        return ruleKey +
            ':' +
            buildFindingFingerprint(ruleKey, endpoint).left(24);
    }

    private static String buildFindingKey(
        String ruleKey,
        String endpointFingerprint
    ) {
        return ruleKey +
            ':' +
            buildFindingFingerprint(ruleKey, endpointFingerprint).left(24);
    }

    private static String buildFindingFingerprint(
        String ruleKey,
        EndpointRecord endpoint
    ) {
        return buildFindingFingerprint(
            ruleKey,
            buildEndpointFingerprint(endpoint)
        );
    }

    private static String buildFindingFingerprint(
        String ruleKey,
        String endpointFingerprint
    ) {
        String source = ruleKey + '|' + endpointFingerprint;
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildEndpointFingerprint(EndpointRecord endpoint) {
        return buildEndpointFingerprint(
            endpoint,
            getRedactedEndpoint(endpoint),
            getDisplayName(endpoint),
            getEndpointTypeDisplay(endpoint),
            getSourceObjectApiName(endpoint),
            getSourceClassDisplay(endpoint)
        );
    }

    private static String buildEndpointFingerprint(
        EndpointRecord endpoint,
        String redactedEndpoint,
        String displayName,
        String endpointTypeDisplay,
        String sourceObjectApiName,
        String sourceClassDisplay
    ) {
        String source =
            endpointTypeDisplay +
            '|' +
            sourceObjectApiName +
            '|' +
            displayName +
            '|' +
            redactedEndpoint +
            '|' +
            sourceClassDisplay;
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        String endpointFingerprint
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            detailType +
            '|' +
            endpointFingerprint;
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String readString(
        Map<String, Object> row,
        String fieldName
    ) {
        if (row == null || String.isBlank(fieldName)) {
            return null;
        }

        Object value = row.get(fieldName);
        return value == null ? null : String.valueOf(value);
    }

    private static Boolean readBoolean(
        Map<String, Object> row,
        String fieldName
    ) {
        Object value = row == null ? null : row.get(fieldName);

        if (value == null) {
            return null;
        }

        if (value instanceof Boolean) {
            return (Boolean) value;
        }

        return String.valueOf(value).toLowerCase() == 'true';
    }

    private static String firstNonBlank(
        String firstValue,
        String secondValue,
        String thirdValue,
        String fallbackValue
    ) {
        if (!String.isBlank(firstValue)) {
            return firstValue;
        }

        if (!String.isBlank(secondValue)) {
            return secondValue;
        }

        if (!String.isBlank(thirdValue)) {
            return thirdValue;
        }

        return fallbackValue;
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
