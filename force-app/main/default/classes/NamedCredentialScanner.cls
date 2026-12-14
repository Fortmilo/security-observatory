public inherited sharing class NamedCredentialScanner {
    private static final String TOOLING_QUERY_PATH = '/services/data/v66.0/tooling/query/?q=';
    private static final String TOOLING_DESCRIBE_PATH_PREFIX = '/services/data/v66.0/tooling/sobjects/';
    private static final String TOOLING_DESCRIBE_PATH_SUFFIX = '/describe';
    private static final String CLASSIFICATION_NAMED_CREDENTIAL_MISSING = SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
    private static final String CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED = SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED;
    private static final String CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS = SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS;
    private static final String CLASSIFICATION_UNAVAILABLE = SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE;
    private static final String CLASSIFICATION_UNKNOWN = SecurityToolingPreflightService.CLASSIFICATION_UNKNOWN;
    private static final String SECTION = 'Named Credentials';
    private static final String NAMED_CREDENTIAL_OBJECT = 'NamedCredential';
    private static final String EXTERNAL_CREDENTIAL_OBJECT = 'ExternalCredential';
    private static final String TOTAL_METRIC_KEY = 'namedcredential.total_count';
    private static final String EXTERNAL_CREDENTIAL_METRIC_KEY = 'namedcredential.external_credential_count';
    private static final String ANONYMOUS_METRIC_KEY = 'namedcredential.anonymous_count';
    private static final String MERGE_HEADER_METRIC_KEY = 'namedcredential.merge_fields_header_count';
    private static final String MERGE_BODY_METRIC_KEY = 'namedcredential.merge_fields_body_count';
    private static final String MISSING_EXTERNAL_CREDENTIAL_METRIC_KEY = 'namedcredential.missing_external_credential_count';
    private static final String ANONYMOUS_RULE_KEY = 'namedcredential.anonymous';
    private static final String MERGE_HEADER_RULE_KEY = 'namedcredential.merge_fields_header';
    private static final String MERGE_BODY_RULE_KEY = 'namedcredential.merge_fields_body';
    private static final String MISSING_EXTERNAL_CREDENTIAL_RULE_KEY = 'namedcredential.missing_external_credential';
    private static final String HTTP_ENDPOINT_RULE_KEY = 'namedcredential.http_endpoint';
    private static final String AVAILABILITY_RULE_KEY = 'namedcredential.availability';
    private static final Integer MAX_NAMED_CREDENTIAL_ROWS = 5000;
    private static final Integer MAX_EXTERNAL_CREDENTIAL_ROWS = 5000;
    private static final Integer MAX_DETAIL_ROWS = 3000;
    private static final Integer MAX_FINDINGS = 1000;

    @TestVisible
    private static NamedCredentialData testNamedCredentialData;
    @TestVisible
    private static Boolean forceAsyncCollectionForTest = false;

    public class NamedCredentialScannerException extends Exception {
    }
    private class ToolingApiException extends Exception {
        Integer statusCode;
    }

    public class NamedCredentialData {
        public List<NamedCredentialRecord> namedCredentials = new List<NamedCredentialRecord>();
        public List<ExternalCredentialRecord> externalCredentials = new List<ExternalCredentialRecord>();
        public List<String> selectedNamedCredentialFields = new List<String>();
        public List<String> selectedExternalCredentialFields = new List<String>();
        public Boolean externalCredentialReferenceExposed = false;
        public Boolean hadError = false;
        public String errorMessage;
        public Boolean calloutBlockedByPendingDml = false;
        public Boolean toolingUnavailable = false;
        public String availabilityClassification;
        public Integer availabilityHttpStatusCode;
    }

    public class NamedCredentialRecord {
        public String namedCredentialId;
        public String developerName;
        public String masterLabel;
        public String endpoint;
        public String principalType;
        public String authProviderId;
        public Boolean generateAuthorizationHeader;
        public Boolean allowMergeFieldsInHeader;
        public Boolean allowMergeFieldsInBody;
        public String externalCredentialReference;
        public Boolean externalCredentialReferenceAvailable = false;
        public String createdDate;
    }

    public class ExternalCredentialRecord {
        public String externalCredentialId;
        public String developerName;
        public String masterLabel;
        public String authenticationProtocol;
        public String createdDate;
    }

    public static void scan(Id securityScanId) {
        runScan(securityScanId, true, null);
    }

    public static void scan(
        Id securityScanId,
        SecurityToolingPreflightService.PreflightResult preflightResult
    ) {
        runScan(securityScanId, true, preflightResult);
    }

    public static NamedCredentialData collectNamedCredentialData() {
        return collectToolingNamedCredentialData(null);
    }

    public static void scanWithNamedCredentialData(
        Id securityScanId,
        NamedCredentialData data
    ) {
        runScanWithData(securityScanId, data);
    }

    private static void runScan(
        Id securityScanId,
        Boolean allowAsyncFallback,
        SecurityToolingPreflightService.PreflightResult preflightResult
    ) {
        if (securityScanId == null) {
            throw new NamedCredentialScannerException(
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

        if (
            Test.isRunningTest() &&
            forceAsyncCollectionForTest &&
            allowAsyncFallback
        ) {
            System.enqueueJob(
                new NamedCredentialCalloutQueueable(securityScanId)
            );
            return;
        }

        NamedCredentialData data = collectToolingNamedCredentialData(
            preflightResult
        );

        if (allowAsyncFallback && data.calloutBlockedByPendingDml) {
            System.enqueueJob(
                new NamedCredentialCalloutQueueable(securityScanId)
            );
            SecurityObservatoryLogger.warning(
                'NamedCredentialScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Named Credential Tooling API collection deferred to a fresh queueable transaction. Reason=' +
                sanitiseText(data.errorMessage)
            );
            return;
        }

        runScanWithData(securityScanId, data);
    }

    private static void runScanWithData(
        Id securityScanId,
        NamedCredentialData data
    ) {
        if (securityScanId == null) {
            throw new NamedCredentialScannerException(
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
        NamedCredentialData safeData = data == null
            ? new NamedCredentialData()
            : data;
        NamedCredentialSummary summary = buildSummary(safeData);
        Integer metricsInserted = insertMetrics(
            securityScanId,
            scanDate,
            summary,
            safeData
        );
        Integer detailRowsInserted = insertDetailRows(
            securityScanId,
            scanDate,
            safeData
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            safeData
        );

        if (safeData.hadError) {
            SecurityObservatoryLogger.warning(
                'NamedCredentialScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Named Credential scanner completed with Tooling API error. Error=' +
                sanitiseText(safeData.errorMessage)
            );
        } else {
            SecurityObservatoryLogger.info(
                'NamedCredentialScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Named Credential scanner completed. NamedCredentials=' +
                    summary.totalCount +
                    '; ExternalCredentials=' +
                    summary.externalCredentialCount +
                    '; Anonymous=' +
                    summary.anonymousCount +
                    '; HeaderMergeFields=' +
                    summary.mergeFieldsHeaderCount +
                    '; BodyMergeFields=' +
                    summary.mergeFieldsBodyCount +
                    '; MissingExternalCredentials=' +
                    summary.missingExternalCredentialCount +
                    '; MetricsInserted=' +
                    metricsInserted +
                    '; DetailRowsInserted=' +
                    detailRowsInserted +
                    '; FindingsInserted=' +
                    findingsInserted
            );
        }
    }

    private class NamedCredentialCalloutQueueable implements Queueable, Database.AllowsCallouts {
        private Id securityScanId;

        NamedCredentialCalloutQueueable(Id securityScanId) {
            this.securityScanId = securityScanId;
        }

        public void execute(QueueableContext context) {
            runScan(securityScanId, false, null);
        }
    }

    private class NamedCredentialSummary {
        Integer totalCount = 0;
        Integer externalCredentialCount = 0;
        Integer anonymousCount = 0;
        Integer mergeFieldsHeaderCount = 0;
        Integer mergeFieldsBodyCount = 0;
        Integer missingExternalCredentialCount = 0;
    }

    private static NamedCredentialData collectToolingNamedCredentialData(
        SecurityToolingPreflightService.PreflightResult providedPreflightResult
    ) {
        if (Test.isRunningTest() && testNamedCredentialData != null) {
            return testNamedCredentialData;
        }

        SecurityToolingPreflightService.PreflightResult preflightResult = providedPreflightResult ==
            null
            ? SecurityToolingPreflightService.checkSelfCalloutAccess()
            : SecurityToolingPreflightService.copyResult(
                  providedPreflightResult
              );
        if (preflightResult == null || preflightResult.available != true) {
            return buildUnavailableDataFromPreflight(preflightResult);
        }

        NamedCredentialData data = new NamedCredentialData();

        try {
            Set<String> availableNamedCredentialFields = describeToolingFields(
                NAMED_CREDENTIAL_OBJECT
            );
            List<String> selectedFields = buildNamedCredentialSelectFields(
                availableNamedCredentialFields
            );
            data.selectedNamedCredentialFields.addAll(selectedFields);
            data.externalCredentialReferenceExposed = hasExternalCredentialReferenceField(
                selectedFields
            );

            String queryText =
                'SELECT ' +
                String.join(selectedFields, ', ') +
                ' FROM ' +
                NAMED_CREDENTIAL_OBJECT +
                ' LIMIT ' +
                MAX_NAMED_CREDENTIAL_ROWS;
            Map<String, Object> payload = runToolingQuery(queryText);

            for (Object rowObject : getRecords(payload)) {
                data.namedCredentials.add(
                    toNamedCredentialRecord(
                        asMap(rowObject),
                        data.externalCredentialReferenceExposed
                    )
                );
            }
        } catch (Exception ex) {
            data.hadError = true;
            data.errorMessage = appendMessage(
                data.errorMessage,
                ex.getMessage()
            );
            data.calloutBlockedByPendingDml =
                data.calloutBlockedByPendingDml || isPendingDmlCalloutError(ex);
            if (!data.calloutBlockedByPendingDml) {
                captureAvailabilityOutcome(data, ex);
            }
        }

        if (data.calloutBlockedByPendingDml) {
            return data;
        }

        try {
            Set<String> availableExternalCredentialFields = describeToolingFields(
                EXTERNAL_CREDENTIAL_OBJECT
            );
            List<String> selectedFields = buildExternalCredentialSelectFields(
                availableExternalCredentialFields
            );
            data.selectedExternalCredentialFields.addAll(selectedFields);

            String queryText =
                'SELECT ' +
                String.join(selectedFields, ', ') +
                ' FROM ' +
                EXTERNAL_CREDENTIAL_OBJECT +
                ' LIMIT ' +
                MAX_EXTERNAL_CREDENTIAL_ROWS;
            Map<String, Object> payload = runToolingQuery(queryText);

            for (Object rowObject : getRecords(payload)) {
                data.externalCredentials.add(
                    toExternalCredentialRecord(asMap(rowObject))
                );
            }
        } catch (Exception ex) {
            data.hadError = true;
            data.errorMessage = appendMessage(
                data.errorMessage,
                ex.getMessage()
            );
            data.calloutBlockedByPendingDml =
                data.calloutBlockedByPendingDml || isPendingDmlCalloutError(ex);
            if (!data.calloutBlockedByPendingDml) {
                captureAvailabilityOutcome(data, ex);
            }
        }

        return data;
    }

    private static NamedCredentialData buildUnavailableDataFromPreflight(
        SecurityToolingPreflightService.PreflightResult preflightResult
    ) {
        NamedCredentialData data = new NamedCredentialData();
        data.hadError = true;
        data.toolingUnavailable = true;
        data.availabilityClassification = firstNonBlank(
            preflightResult == null ? null : preflightResult.classification,
            null,
            null,
            CLASSIFICATION_UNKNOWN
        );
        data.availabilityHttpStatusCode = preflightResult == null
            ? null
            : preflightResult.httpStatusCode;
        data.errorMessage = sanitiseText(
            firstNonBlank(
                preflightResult == null ? null : preflightResult.safeMessage,
                null,
                null,
                'Tooling API evidence is unavailable because Security_Observatory_Self is not configured, authorised, or reachable in this org.'
            )
        );
        return data;
    }

    private static Set<String> describeToolingFields(String objectApiName) {
        Map<String, Object> payload = runToolingGet(
            TOOLING_DESCRIBE_PATH_PREFIX +
                objectApiName +
                TOOLING_DESCRIBE_PATH_SUFFIX
        );
        Object fieldsObject = payload.get('fields');
        Set<String> fieldNames = new Set<String>();

        if (fieldsObject instanceof List<Object>) {
            for (Object fieldObject : (List<Object>) fieldsObject) {
                Map<String, Object> fieldMap = asMap(fieldObject);
                String fieldName = readString(fieldMap, 'name');

                if (!String.isBlank(fieldName)) {
                    fieldNames.add(fieldName);
                }
            }
        }

        if (!fieldNames.contains('Id')) {
            throw new ToolingApiException(
                objectApiName +
                ' Tooling API describe did not expose required field Id.'
            );
        }

        return fieldNames;
    }

    private static List<String> buildNamedCredentialSelectFields(
        Set<String> availableFields
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        List<String> optionalFields = new List<String>{
            'DeveloperName',
            'MasterLabel',
            'Endpoint',
            'PrincipalType',
            'AuthProviderId',
            'CalloutOptionsGenerateAuthorizationHeader',
            'CalloutOptionsAllowMergeFieldsInHeader',
            'CalloutOptionsAllowMergeFieldsInBody',
            'ExternalCredential',
            'ExternalCredentialId',
            'ExternalCredentialName',
            'CreatedDate'
        };

        for (String fieldName : optionalFields) {
            if (availableFields.contains(fieldName)) {
                selectedFields.add(fieldName);
            }
        }

        return selectedFields;
    }

    private static List<String> buildExternalCredentialSelectFields(
        Set<String> availableFields
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        List<String> optionalFields = new List<String>{
            'DeveloperName',
            'MasterLabel',
            'AuthenticationProtocol',
            'CreatedDate'
        };

        for (String fieldName : optionalFields) {
            if (availableFields.contains(fieldName)) {
                selectedFields.add(fieldName);
            }
        }

        return selectedFields;
    }

    private static Boolean hasExternalCredentialReferenceField(
        List<String> selectedFields
    ) {
        return selectedFields != null &&
            (selectedFields.contains('ExternalCredential') ||
            selectedFields.contains('ExternalCredentialId') ||
            selectedFields.contains('ExternalCredentialName'));
    }

    private static Map<String, Object> runToolingQuery(String queryText) {
        return runToolingGet(
            TOOLING_QUERY_PATH + encodeToolingQuery(queryText)
        );
    }

    private static Map<String, Object> runToolingGet(String relativePath) {
        HttpRequest request = new HttpRequest();
        request.setMethod('GET');
        request.setEndpoint(
            SecuritySelfCalloutEndpoint.calloutPrefix() + relativePath
        );
        request.setTimeout(20000);

        HttpResponse response = new Http().send(request);
        Integer statusCode = response.getStatusCode();

        if (statusCode < 200 || statusCode > 299) {
            ToolingApiException apiException = new ToolingApiException(
                'Tooling API request failed with HTTP ' + statusCode + '.'
            );
            apiException.statusCode = statusCode;
            throw apiException;
        }

        Object payload = JSON.deserializeUntyped(response.getBody());

        if (!(payload instanceof Map<String, Object>)) {
            throw new ToolingApiException(
                'Tooling API request returned an unexpected payload.'
            );
        }

        return (Map<String, Object>) payload;
    }

    private static List<Object> getRecords(Map<String, Object> payload) {
        Object records = payload == null ? null : payload.get('records');

        if (records instanceof List<Object>) {
            return (List<Object>) records;
        }

        if (payload != null && payload.containsKey('records')) {
            throw new ToolingApiException(
                'Tooling API query returned an unexpected records payload.'
            );
        }

        return new List<Object>();
    }

    private static String encodeToolingQuery(String queryText) {
        return EncodingUtil.urlEncode(queryText, 'UTF-8').replace('+', '%20');
    }

    private static Map<String, Object> asMap(Object value) {
        if (value instanceof Map<String, Object>) {
            return (Map<String, Object>) value;
        }

        return new Map<String, Object>();
    }

    private static NamedCredentialRecord toNamedCredentialRecord(
        Map<String, Object> row,
        Boolean externalCredentialReferenceExposed
    ) {
        NamedCredentialRecord record = new NamedCredentialRecord();
        record.namedCredentialId = sanitiseText(readString(row, 'Id'));
        record.developerName = sanitiseText(readString(row, 'DeveloperName'));
        record.masterLabel = sanitiseText(readString(row, 'MasterLabel'));
        record.endpoint = readString(row, 'Endpoint');
        record.principalType = sanitiseText(readString(row, 'PrincipalType'));
        record.authProviderId = sanitiseText(readString(row, 'AuthProviderId'));
        record.generateAuthorizationHeader = readBoolean(
            row,
            'CalloutOptionsGenerateAuthorizationHeader'
        );
        record.allowMergeFieldsInHeader = readBoolean(
            row,
            'CalloutOptionsAllowMergeFieldsInHeader'
        );
        record.allowMergeFieldsInBody = readBoolean(
            row,
            'CalloutOptionsAllowMergeFieldsInBody'
        );
        record.externalCredentialReference = sanitiseText(
            firstNonBlank(
                readString(row, 'ExternalCredential'),
                readString(row, 'ExternalCredentialId'),
                readString(row, 'ExternalCredentialName'),
                null
            )
        );
        record.externalCredentialReferenceAvailable =
            externalCredentialReferenceExposed == true;
        record.createdDate = sanitiseText(readString(row, 'CreatedDate'));
        return record;
    }

    private static ExternalCredentialRecord toExternalCredentialRecord(
        Map<String, Object> row
    ) {
        ExternalCredentialRecord record = new ExternalCredentialRecord();
        record.externalCredentialId = sanitiseText(readString(row, 'Id'));
        record.developerName = sanitiseText(readString(row, 'DeveloperName'));
        record.masterLabel = sanitiseText(readString(row, 'MasterLabel'));
        record.authenticationProtocol = sanitiseText(
            readString(row, 'AuthenticationProtocol')
        );
        record.createdDate = sanitiseText(readString(row, 'CreatedDate'));
        return record;
    }

    private static NamedCredentialSummary buildSummary(
        NamedCredentialData data
    ) {
        NamedCredentialSummary summary = new NamedCredentialSummary();
        List<NamedCredentialRecord> namedCredentials = getNamedCredentials(
            data
        );
        List<ExternalCredentialRecord> externalCredentials = getExternalCredentials(
            data
        );
        summary.totalCount = namedCredentials.size();
        summary.externalCredentialCount = externalCredentials.size();

        for (NamedCredentialRecord record : namedCredentials) {
            if (isAnonymous(record)) {
                summary.anonymousCount++;
            }

            if (record.allowMergeFieldsInHeader == true) {
                summary.mergeFieldsHeaderCount++;
            }

            if (record.allowMergeFieldsInBody == true) {
                summary.mergeFieldsBodyCount++;
            }

            if (isMissingExternalCredential(record)) {
                summary.missingExternalCredentialCount++;
            }
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        NamedCredentialSummary summary,
        NamedCredentialData data
    ) {
        if (hasAvailabilityIssue(data)) {
            return 0;
        }

        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                TOTAL_METRIC_KEY,
                'Named Credentials',
                summary.totalCount,
                summary.totalCount > 0 ? 'Info' : 'None',
                210,
                data
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXTERNAL_CREDENTIAL_METRIC_KEY,
                'External Credentials',
                summary.externalCredentialCount,
                summary.externalCredentialCount > 0 ? 'Info' : 'None',
                211,
                data
            ),
            buildMetric(
                securityScanId,
                scanDate,
                ANONYMOUS_METRIC_KEY,
                'Anonymous Named Credentials',
                summary.anonymousCount,
                summary.anonymousCount > 0 ? 'Medium' : 'None',
                212,
                data
            ),
            buildMetric(
                securityScanId,
                scanDate,
                MERGE_HEADER_METRIC_KEY,
                'Named Credentials With Header Merge Fields',
                summary.mergeFieldsHeaderCount,
                summary.mergeFieldsHeaderCount > 0 ? 'High' : 'None',
                213,
                data
            ),
            buildMetric(
                securityScanId,
                scanDate,
                MERGE_BODY_METRIC_KEY,
                'Named Credentials With Body Merge Fields',
                summary.mergeFieldsBodyCount,
                summary.mergeFieldsBodyCount > 0 ? 'Medium' : 'None',
                214,
                data
            ),
            buildMetric(
                securityScanId,
                scanDate,
                MISSING_EXTERNAL_CREDENTIAL_METRIC_KEY,
                'Named Credentials Missing External Credential',
                summary.missingExternalCredentialCount,
                summary.missingExternalCredentialCount > 0 ? 'Medium' : 'None',
                215,
                data
            )
        };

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
        Integer displayOrder,
        NamedCredentialData data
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
        metric.Evidence__c = buildMetricEvidence(data);
        metric.Recommendation__c = 'Review Named Credential and External Credential configuration manually in Salesforce Setup. Assess External Credential governance where appropriate. This recommendation is advisory; the Observatory does not change org configuration.';
        return metric;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        NamedCredentialData data
    ) {
        List<Security_Scan_Detail__c> detailRows = new List<Security_Scan_Detail__c>();

        if (hasAvailabilityIssue(data)) {
            detailRows.add(
                buildAvailabilityDetailRow(securityScanId, scanDate, data)
            );
            Database.insert(detailRows, AccessLevel.USER_MODE);
            return detailRows.size();
        }

        for (NamedCredentialRecord record : getNamedCredentials(data)) {
            addRiskDetailRows(detailRows, securityScanId, scanDate, record);
        }

        for (NamedCredentialRecord record : getNamedCredentials(data)) {
            addNamedCredentialDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                record,
                TOTAL_METRIC_KEY,
                'Named Credential Inventory',
                getPrimaryFindingKey(record)
            );
        }

        for (ExternalCredentialRecord record : getExternalCredentials(data)) {
            addExternalCredentialDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                record
            );
        }

        detailRows = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            detailRows
        );
        if (!detailRows.isEmpty()) {
            Database.insert(detailRows, AccessLevel.USER_MODE);
        }

        return detailRows.size();
    }

    private static void addRiskDetailRows(
        List<Security_Scan_Detail__c> detailRows,
        Id securityScanId,
        Date scanDate,
        NamedCredentialRecord record
    ) {
        if (isAnonymous(record)) {
            addNamedCredentialDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                record,
                ANONYMOUS_METRIC_KEY,
                'Anonymous Named Credential',
                buildFindingKey(ANONYMOUS_RULE_KEY, record)
            );
        }

        if (record.allowMergeFieldsInHeader == true) {
            addNamedCredentialDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                record,
                MERGE_HEADER_METRIC_KEY,
                'Header Merge Fields Enabled',
                buildFindingKey(MERGE_HEADER_RULE_KEY, record)
            );
        }

        if (record.allowMergeFieldsInBody == true) {
            addNamedCredentialDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                record,
                MERGE_BODY_METRIC_KEY,
                'Body Merge Fields Enabled',
                buildFindingKey(MERGE_BODY_RULE_KEY, record)
            );
        }

        if (isMissingExternalCredential(record)) {
            addNamedCredentialDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                record,
                MISSING_EXTERNAL_CREDENTIAL_METRIC_KEY,
                'Missing External Credential',
                buildFindingKey(MISSING_EXTERNAL_CREDENTIAL_RULE_KEY, record)
            );
        }
    }

    private static void addNamedCredentialDetailRow(
        List<Security_Scan_Detail__c> detailRows,
        Id securityScanId,
        Date scanDate,
        NamedCredentialRecord record,
        String metricKey,
        String detailType,
        String findingKey
    ) {
        if (detailRows.size() >= MAX_DETAIL_ROWS) {
            return;
        }

        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildDetailKey(
            securityScanId,
            metricKey,
            detailType,
            record
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = detailType;
        detail.SourceObjectApiName__c = NAMED_CREDENTIAL_OBJECT;
        detail.SourceRecordId__c = record == null
            ? null
            : record.namedCredentialId;
        detail.SourceRecordName__c = getNamedCredentialName(record);
        detail.Status__c = getRiskStatus(record).left(255);
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Platform__c = buildNamedCredentialSummaryText(record).left(255);
        detail.Application__c = buildNamedCredentialApplicationText(record)
            .left(255);
        detail.ApiType__c = getPrincipalType(record).left(80);
        detail.RiskLevel__c = getRiskLevel(record);
        detail.Evidence__c = buildEvidence(record);
        detail.Recommendation__c = buildRecommendation(record);
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        detailRows.add(detail);
    }

    private static void addExternalCredentialDetailRow(
        List<Security_Scan_Detail__c> detailRows,
        Id securityScanId,
        Date scanDate,
        ExternalCredentialRecord record
    ) {
        if (detailRows.size() >= MAX_DETAIL_ROWS) {
            return;
        }

        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildExternalCredentialDetailKey(
            securityScanId,
            record
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = EXTERNAL_CREDENTIAL_METRIC_KEY;
        detail.DetailType__c = 'External Credential Inventory';
        detail.SourceObjectApiName__c = EXTERNAL_CREDENTIAL_OBJECT;
        detail.SourceRecordId__c = record == null
            ? null
            : record.externalCredentialId;
        detail.SourceRecordName__c = getExternalCredentialName(record);
        detail.Status__c = 'Inventory record';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Platform__c = ('Authentication Protocol=' +
            getAuthenticationProtocol(record))
            .left(255);
        detail.Application__c = ('Created=' +
            firstNonBlank(
                record == null ? null : record.createdDate,
                null,
                null,
                'Not captured'
            ))
            .left(255);
        detail.ApiType__c = getAuthenticationProtocol(record).left(80);
        detail.RiskLevel__c = 'Info';
        detail.Evidence__c = buildExternalCredentialEvidence(record);
        detail.Recommendation__c = 'Review External Credential ownership and authentication protocol manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        detailRows.add(detail);
    }

    private static Security_Scan_Detail__c buildAvailabilityDetailRow(
        Id securityScanId,
        Date scanDate,
        NamedCredentialData data
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildAvailabilityDetailKey(securityScanId, data);
        detail.Section__c = SECTION;
        detail.MetricKey__c = TOTAL_METRIC_KEY;
        detail.FindingKey__c = buildAvailabilityFindingKey(data);
        detail.DetailType__c = 'Named Credential Availability';
        detail.SourceObjectApiName__c = NAMED_CREDENTIAL_OBJECT;
        detail.SourceRecordName__c = 'Named Credential inventory';
        detail.Status__c = getAvailabilityStatusLabel(data);
        detail.ApiType__c = getAvailabilityClassification(data).left(80);
        detail.RiskLevel__c = getAvailabilitySeverity(data);
        detail.Evidence__c = buildAvailabilityEvidence(data);
        detail.Recommendation__c = buildAvailabilityRecommendation(data);
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = System.now();
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Finding__c buildAvailabilityFinding(
        Id securityScanId,
        Date scanDate,
        NamedCredentialData data
    ) {
        String severity = getAvailabilitySeverity(data);

        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildAvailabilityFindingKey(data);
        finding.FindingFingerprint__c = buildAvailabilityFingerprint(data);
        finding.Title__c = buildAvailabilityFindingTitle(data);
        finding.Category__c = 'Named Credential';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildAvailabilityEvidence(data);
        finding.Recommendation__c = buildAvailabilityRecommendation(data);
        finding.SourceObjectApiName__c = NAMED_CREDENTIAL_OBJECT;
        finding.SourceRecordName__c = 'Named Credential inventory';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        NamedCredentialData data
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        if (hasAvailabilityIssue(data)) {
            findings.add(
                buildAvailabilityFinding(securityScanId, scanDate, data)
            );
            Database.insert(findings, AccessLevel.USER_MODE);
            return findings.size();
        }

        List<NamedCredentialRecord> safeRecords = data == null ||
            data.namedCredentials == null
            ? new List<NamedCredentialRecord>()
            : data.namedCredentials;

        for (NamedCredentialRecord record : safeRecords) {
            addFindingIfNeeded(
                findings,
                securityScanId,
                scanDate,
                record,
                HTTP_ENDPOINT_RULE_KEY,
                'HTTP Named Credential endpoint configured',
                'High'
            );
            addFindingIfNeeded(
                findings,
                securityScanId,
                scanDate,
                record,
                MERGE_HEADER_RULE_KEY,
                'Header merge fields enabled on Named Credential',
                'High'
            );
            addFindingIfNeeded(
                findings,
                securityScanId,
                scanDate,
                record,
                ANONYMOUS_RULE_KEY,
                'Anonymous Named Credential principal',
                'Medium'
            );
            addFindingIfNeeded(
                findings,
                securityScanId,
                scanDate,
                record,
                MERGE_BODY_RULE_KEY,
                'Body merge fields enabled on Named Credential',
                'Medium'
            );
            addFindingIfNeeded(
                findings,
                securityScanId,
                scanDate,
                record,
                MISSING_EXTERNAL_CREDENTIAL_RULE_KEY,
                'Named Credential missing External Credential',
                'Medium'
            );

            if (findings.size() >= MAX_FINDINGS) {
                break;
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

    private static void addFindingIfNeeded(
        List<Security_Finding__c> findings,
        Id securityScanId,
        Date scanDate,
        NamedCredentialRecord record,
        String ruleKey,
        String title,
        String severity
    ) {
        if (findings.size() >= MAX_FINDINGS || !matchesRule(record, ruleKey)) {
            return;
        }

        findings.add(
            buildFinding(
                securityScanId,
                scanDate,
                record,
                ruleKey,
                title,
                severity
            )
        );
    }

    private static Security_Finding__c buildFinding(
        Id securityScanId,
        Date scanDate,
        NamedCredentialRecord record,
        String ruleKey,
        String title,
        String severity
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildFindingKey(ruleKey, record);
        finding.FindingFingerprint__c = buildFindingFingerprint(
            ruleKey,
            record
        );
        finding.Title__c = (title +
            ': ' +
            getNamedCredentialName(record))
            .left(255);
        finding.Category__c = 'Named Credential';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = severity == 'High' ? 80 : 50;
        finding.Evidence__c = buildEvidence(record);
        finding.Recommendation__c = buildRuleRecommendation(ruleKey);
        finding.SourceObjectApiName__c = NAMED_CREDENTIAL_OBJECT;
        finding.SourceRecordId__c = record == null
            ? null
            : record.namedCredentialId;
        finding.SourceRecordName__c = getNamedCredentialName(record);
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.OBSERVED
        );
        return finding;
    }

    private static Boolean matchesRule(
        NamedCredentialRecord record,
        String ruleKey
    ) {
        if (ruleKey == HTTP_ENDPOINT_RULE_KEY) {
            return isHttpEndpoint(record);
        }

        if (ruleKey == MERGE_HEADER_RULE_KEY) {
            return record != null && record.allowMergeFieldsInHeader == true;
        }

        if (ruleKey == ANONYMOUS_RULE_KEY) {
            return isAnonymous(record);
        }

        if (ruleKey == MERGE_BODY_RULE_KEY) {
            return record != null && record.allowMergeFieldsInBody == true;
        }

        if (ruleKey == MISSING_EXTERNAL_CREDENTIAL_RULE_KEY) {
            return isMissingExternalCredential(record);
        }

        return false;
    }

    private static Boolean isAnonymous(NamedCredentialRecord record) {
        String principalType = normalise(
            record == null ? null : record.principalType
        );
        return principalType.contains('anonymous');
    }

    private static Boolean isMissingExternalCredential(
        NamedCredentialRecord record
    ) {
        return record != null &&
            record.externalCredentialReferenceAvailable == true &&
            !isAnonymous(record) &&
            String.isBlank(record.externalCredentialReference);
    }

    private static Boolean isHttpEndpoint(NamedCredentialRecord record) {
        return getEndpointProtocol(record) == 'HTTP';
    }

    private static String getRiskLevel(NamedCredentialRecord record) {
        if (
            isHttpEndpoint(record) ||
            (record != null &&
            record.allowMergeFieldsInHeader == true)
        ) {
            return 'High';
        }

        if (
            isAnonymous(record) ||
            (record != null &&
            record.allowMergeFieldsInBody == true) ||
            isMissingExternalCredential(record)
        ) {
            return 'Medium';
        }

        return 'Info';
    }

    private static Decimal getRiskScore(String severity) {
        if (severity == 'High') {
            return 80;
        }

        if (severity == 'Medium') {
            return 50;
        }

        return 10;
    }

    private static Boolean hasAvailabilityIssue(NamedCredentialData data) {
        return data != null && data.toolingUnavailable == true;
    }

    private static String getAvailabilitySeverity(NamedCredentialData data) {
        return 'Medium';
    }

    private static String getAvailabilityClassification(
        NamedCredentialData data
    ) {
        return String.isBlank(
                data == null ? null : data.availabilityClassification
            )
            ? CLASSIFICATION_UNAVAILABLE
            : data.availabilityClassification;
    }

    private static String getAvailabilityStatusLabel(NamedCredentialData data) {
        String classification = getAvailabilityClassification(data);

        if (classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING) {
            return 'Setup required';
        }

        if (classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED) {
            return 'Auth required';
        }

        if (classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS) {
            return 'Permission review required';
        }

        return 'Review required';
    }

    private static String buildAvailabilityFindingTitle(
        NamedCredentialData data
    ) {
        String classification = getAvailabilityClassification(data);

        if (classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING) {
            return 'Named Credential self-callout setup is incomplete';
        }

        if (classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED) {
            return 'Named Credential self-callout requires principal re-authentication';
        }

        if (classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS) {
            return 'Named Credential self-callout access requires review';
        }

        return 'Named Credential data availability requires review';
    }

    private static String buildAvailabilityEvidence(NamedCredentialData data) {
        List<String> evidenceParts = new List<String>{
            'Named Credential Tooling API evidence is unavailable through Named Credential Security_Observatory_Self.'
        };
        evidenceParts.add(
            'Classification=' + getAvailabilityClassification(data) + '.'
        );

        if (data != null && data.availabilityHttpStatusCode != null) {
            evidenceParts.add(
                'HTTP status=' +
                    String.valueOf(data.availabilityHttpStatusCode) +
                    '.'
            );
        }

        evidenceParts.add(
            'The scanner skipped NamedCredential and ExternalCredential Tooling API collection and did not store namedcredential.total_count or namedcredential.external_credential_count as observed values.'
        );

        return sanitiseText(String.join(evidenceParts, ' ')).left(30000);
    }

    private static String buildAvailabilityRecommendation(
        NamedCredentialData data
    ) {
        String classification = getAvailabilityClassification(data);

        if (classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING) {
            return 'Configure Security_Observatory_Self Named Credential and External Credential principal access, then rerun Named Credential scanning. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED) {
            return 'Review the Security_Observatory_Self External Credential principal authentication, then rerun Named Credential scanning if appropriate. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS) {
            return 'Review Security_Observatory_Self access and External Credential principal permissions before rerunning Named Credential scanning. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        return 'Review Named Credential Security_Observatory_Self access before relying on Named Credential inventory evidence. This recommendation is advisory; the Observatory does not change org configuration.';
    }

    private static String getRiskStatus(NamedCredentialRecord record) {
        if (isHttpEndpoint(record)) {
            return 'HTTP endpoint review required';
        }

        if (record != null && record.allowMergeFieldsInHeader == true) {
            return 'Header merge fields enabled';
        }

        if (isAnonymous(record)) {
            return 'Anonymous principal review required';
        }

        if (record != null && record.allowMergeFieldsInBody == true) {
            return 'Body merge fields enabled';
        }

        if (isMissingExternalCredential(record)) {
            return 'External Credential reference missing';
        }

        return 'Inventory record';
    }

    private static String getPrimaryFindingKey(NamedCredentialRecord record) {
        if (isHttpEndpoint(record)) {
            return buildFindingKey(HTTP_ENDPOINT_RULE_KEY, record);
        }

        if (record != null && record.allowMergeFieldsInHeader == true) {
            return buildFindingKey(MERGE_HEADER_RULE_KEY, record);
        }

        if (isAnonymous(record)) {
            return buildFindingKey(ANONYMOUS_RULE_KEY, record);
        }

        if (record != null && record.allowMergeFieldsInBody == true) {
            return buildFindingKey(MERGE_BODY_RULE_KEY, record);
        }

        if (isMissingExternalCredential(record)) {
            return buildFindingKey(
                MISSING_EXTERNAL_CREDENTIAL_RULE_KEY,
                record
            );
        }

        return null;
    }

    private static String buildNamedCredentialSummaryText(
        NamedCredentialRecord record
    ) {
        return sanitiseText(
            'Endpoint=' +
                getEndpointSummary(record) +
                '; Principal=' +
                getPrincipalType(record) +
                '; ExternalCredential=' +
                getExternalCredentialReference(record)
        );
    }

    private static String buildNamedCredentialApplicationText(
        NamedCredentialRecord record
    ) {
        return sanitiseText(
            'AuthProvider=' +
                (String.isBlank(record == null ? null : record.authProviderId)
                    ? 'Not captured'
                    : 'Present') +
                '; GenerateAuthorizationHeader=' +
                formatBoolean(
                    record == null ? null : record.generateAuthorizationHeader
                ) +
                '; HeaderMergeFields=' +
                formatBoolean(
                    record == null ? null : record.allowMergeFieldsInHeader
                ) +
                '; BodyMergeFields=' +
                formatBoolean(
                    record == null ? null : record.allowMergeFieldsInBody
                )
        );
    }

    private static String buildEvidence(NamedCredentialRecord record) {
        return sanitiseText(
                'Named Credential=' +
                    getNamedCredentialName(record) +
                    '; Endpoint=' +
                    getEndpointSummary(record) +
                    '; Protocol=' +
                    getEndpointProtocol(record) +
                    '; Principal=' +
                    getPrincipalType(record) +
                    '; Auth Provider=' +
                    (String.isBlank(
                            record == null ? null : record.authProviderId
                        )
                        ? 'Not captured'
                        : 'Present') +
                    '; External Credential=' +
                    getExternalCredentialReference(record) +
                    '; Generate Authorization Header=' +
                    formatBoolean(
                        record == null
                            ? null
                            : record.generateAuthorizationHeader
                    ) +
                    '; Header Merge Fields=' +
                    formatBoolean(
                        record == null ? null : record.allowMergeFieldsInHeader
                    ) +
                    '; Body Merge Fields=' +
                    formatBoolean(
                        record == null ? null : record.allowMergeFieldsInBody
                    ) +
                    '; Status=' +
                    getRiskStatus(record) +
                    '. Query strings, fragments, embedded credentials, secrets, tokens, passwords, auth headers, session identifiers, private keys and raw credential values are not stored.'
            )
            .left(30000);
    }

    private static String buildExternalCredentialEvidence(
        ExternalCredentialRecord record
    ) {
        return sanitiseText(
                'External Credential=' +
                    getExternalCredentialName(record) +
                    '; Authentication Protocol=' +
                    getAuthenticationProtocol(record) +
                    '; Created=' +
                    firstNonBlank(
                        record == null ? null : record.createdDate,
                        null,
                        null,
                        'Not captured'
                    ) +
                    '. Secrets, tokens, passwords, auth headers, session identifiers, private keys and raw credential values are not stored.'
            )
            .left(30000);
    }

    private static String buildRecommendation(NamedCredentialRecord record) {
        if (isHttpEndpoint(record)) {
            return 'Assess whether HTTPS is supported for this Named Credential and review transport security. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (record != null && record.allowMergeFieldsInHeader == true) {
            return 'Review header merge field usage manually in Salesforce Setup and confirm whether it is explicitly required. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (isAnonymous(record)) {
            return 'Review anonymous Named Credential usage manually in Salesforce Setup and assess External Credential governance where appropriate. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (record != null && record.allowMergeFieldsInBody == true) {
            return 'Review body merge field usage manually in Salesforce Setup and confirm whether it is explicitly required. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (isMissingExternalCredential(record)) {
            return 'Review this Named Credential manually in Salesforce Setup and assess External Credential governance where appropriate. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        return 'Review this Named Credential manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
    }

    private static String buildRuleRecommendation(String ruleKey) {
        if (ruleKey == HTTP_ENDPOINT_RULE_KEY) {
            return 'Assess whether HTTPS is supported for this Named Credential and review transport security. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (ruleKey == MERGE_HEADER_RULE_KEY) {
            return 'Review header merge field usage manually in Salesforce Setup and confirm whether it is explicitly required. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (ruleKey == ANONYMOUS_RULE_KEY) {
            return 'Review anonymous Named Credential usage manually in Salesforce Setup and assess External Credential governance where appropriate. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (ruleKey == MERGE_BODY_RULE_KEY) {
            return 'Review body merge field usage manually in Salesforce Setup and confirm whether it is explicitly required. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (ruleKey == MISSING_EXTERNAL_CREDENTIAL_RULE_KEY) {
            return 'Review this Named Credential manually in Salesforce Setup and assess External Credential governance where appropriate. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        return 'Review this Named Credential manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
    }

    private static String buildMetricEvidence(NamedCredentialData data) {
        String evidence = 'Named Credential metrics generated through Tooling API using Named Credential Security_Observatory_Self.';

        if (
            data != null &&
            data.selectedNamedCredentialFields != null &&
            !data.selectedNamedCredentialFields.isEmpty()
        ) {
            evidence +=
                ' NamedCredential fields=' +
                String.join(data.selectedNamedCredentialFields, ', ') +
                '.';
        }

        if (
            data != null &&
            data.selectedExternalCredentialFields != null &&
            !data.selectedExternalCredentialFields.isEmpty()
        ) {
            evidence +=
                ' ExternalCredential fields=' +
                String.join(data.selectedExternalCredentialFields, ', ') +
                '.';
        }

        evidence +=
            ' External Credential reference exposed=' +
            String.valueOf(
                data != null && data.externalCredentialReferenceExposed == true
            ) +
            '.';
        evidence += ' Query strings, fragments, embedded credentials, secrets, tokens, passwords, auth headers, session identifiers, private keys and raw credential values are not stored.';

        if (
            data != null &&
            data.hadError &&
            !String.isBlank(data.errorMessage)
        ) {
            evidence +=
                ' Tooling API collection issue=' +
                sanitiseText(data.errorMessage).left(1000) +
                '.';
        }

        return evidence.left(30000);
    }

    private static String getNamedCredentialName(NamedCredentialRecord record) {
        return sanitiseText(
                firstNonBlank(
                    record == null ? null : record.masterLabel,
                    record == null ? null : record.developerName,
                    record == null ? null : record.namedCredentialId,
                    'Unknown Named Credential'
                )
            )
            .left(255);
    }

    private static String getExternalCredentialName(
        ExternalCredentialRecord record
    ) {
        return sanitiseText(
                firstNonBlank(
                    record == null ? null : record.masterLabel,
                    record == null ? null : record.developerName,
                    record == null ? null : record.externalCredentialId,
                    'Unknown External Credential'
                )
            )
            .left(255);
    }

    private static String getPrincipalType(NamedCredentialRecord record) {
        return sanitiseText(
            firstNonBlank(
                record == null ? null : record.principalType,
                null,
                null,
                'Not captured'
            )
        );
    }

    private static String getAuthenticationProtocol(
        ExternalCredentialRecord record
    ) {
        return sanitiseText(
            firstNonBlank(
                record == null ? null : record.authenticationProtocol,
                null,
                null,
                'Not captured'
            )
        );
    }

    private static String getExternalCredentialReference(
        NamedCredentialRecord record
    ) {
        if (
            record == null ||
            record.externalCredentialReferenceAvailable != true
        ) {
            return 'Not exposed';
        }

        return sanitiseText(
            firstNonBlank(
                record.externalCredentialReference,
                null,
                null,
                'Missing'
            )
        );
    }

    private static String getEndpointSummary(NamedCredentialRecord record) {
        String rawEndpoint = record == null ? null : record.endpoint;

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
            return 'Endpoint host not exposed';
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
        Integer credentialIndex = authority.lastIndexOf('@');

        if (credentialIndex >= 0) {
            authority = authority.substring(credentialIndex + 1);
        }

        if (String.isBlank(authority)) {
            return 'Invalid endpoint redacted';
        }

        return (scheme.toUpperCase() +
            ' host ' +
            sanitiseText(authority))
            .left(255);
    }

    private static String getEndpointProtocol(NamedCredentialRecord record) {
        String endpoint = String.isBlank(
                record == null ? null : record.endpoint
            )
            ? ''
            : record.endpoint.trim().toLowerCase();

        if (endpoint.startsWith('http://')) {
            return 'HTTP';
        }

        if (endpoint.startsWith('https://')) {
            return 'HTTPS';
        }

        return 'Not exposed';
    }

    private static List<NamedCredentialRecord> getNamedCredentials(
        NamedCredentialData data
    ) {
        return data == null ||
            data.namedCredentials == null
            ? new List<NamedCredentialRecord>()
            : data.namedCredentials;
    }

    private static List<ExternalCredentialRecord> getExternalCredentials(
        NamedCredentialData data
    ) {
        return data == null ||
            data.externalCredentials == null
            ? new List<ExternalCredentialRecord>()
            : data.externalCredentials;
    }

    private static String buildFindingKey(
        String ruleKey,
        NamedCredentialRecord record
    ) {
        return ruleKey +
            ':' +
            buildFindingFingerprint(ruleKey, record).left(24);
    }

    private static String buildAvailabilityFindingKey(
        NamedCredentialData data
    ) {
        return AVAILABILITY_RULE_KEY +
            ':' +
            buildAvailabilityFingerprint(data).left(24);
    }

    private static String buildFindingFingerprint(
        String ruleKey,
        NamedCredentialRecord record
    ) {
        String source = ruleKey + '|' + buildNamedCredentialFingerprint(record);
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildNamedCredentialFingerprint(
        NamedCredentialRecord record
    ) {
        String source =
            getNamedCredentialName(record) +
            '|' +
            String.valueOf(record == null ? null : record.namedCredentialId) +
            '|' +
            getEndpointSummary(record) +
            '|' +
            getPrincipalType(record);

        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildExternalCredentialFingerprint(
        ExternalCredentialRecord record
    ) {
        String source =
            getExternalCredentialName(record) +
            '|' +
            String.valueOf(
                record == null ? null : record.externalCredentialId
            ) +
            '|' +
            getAuthenticationProtocol(record);

        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildAvailabilityFingerprint(
        NamedCredentialData data
    ) {
        String source =
            TOTAL_METRIC_KEY +
            '|' +
            getAvailabilityClassification(data) +
            '|' +
            String.valueOf(
                data == null ? null : data.availabilityHttpStatusCode
            );

        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        NamedCredentialRecord record
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            detailType +
            '|' +
            buildNamedCredentialFingerprint(record);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String buildAvailabilityDetailKey(
        Id securityScanId,
        NamedCredentialData data
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            TOTAL_METRIC_KEY +
            '|' +
            buildAvailabilityFingerprint(data);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            TOTAL_METRIC_KEY +
            ':' +
            digest.left(24);
    }

    private static String buildExternalCredentialDetailKey(
        Id securityScanId,
        ExternalCredentialRecord record
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            EXTERNAL_CREDENTIAL_METRIC_KEY +
            '|' +
            buildExternalCredentialFingerprint(record);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            EXTERNAL_CREDENTIAL_METRIC_KEY +
            ':' +
            digest.left(24);
    }

    private static String readString(
        Map<String, Object> row,
        String fieldName
    ) {
        Object value = row == null ? null : row.get(fieldName);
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

        String textValue = String.valueOf(value).trim().toLowerCase();

        if (textValue == 'true' || textValue == '1' || textValue == 'yes') {
            return true;
        }

        if (textValue == 'false' || textValue == '0' || textValue == 'no') {
            return false;
        }

        return null;
    }

    private static String appendMessage(
        String existingMessage,
        String newMessage
    ) {
        String safeMessage = sanitiseText(newMessage);
        return String.isBlank(existingMessage)
            ? safeMessage
            : existingMessage + '; ' + safeMessage;
    }

    private static Boolean isPendingDmlCalloutError(Exception ex) {
        String message = normalise(ex == null ? null : ex.getMessage());
        return message.contains('uncommitted work pending') ||
            message.contains('commit or rollback before calling out');
    }

    private static void captureAvailabilityOutcome(
        NamedCredentialData data,
        Exception ex
    ) {
        if (data == null) {
            return;
        }

        data.toolingUnavailable = true;
        data.availabilityClassification = getAvailabilityClassificationFromException(
            ex
        );
        data.availabilityHttpStatusCode = getHttpStatusCode(ex);
    }

    private static String getAvailabilityClassificationFromException(
        Exception ex
    ) {
        Integer httpStatusCode = getHttpStatusCode(ex);

        if (httpStatusCode == 401) {
            return CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED;
        }

        if (httpStatusCode == 403) {
            return CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS;
        }

        return CLASSIFICATION_UNAVAILABLE;
    }

    private static Integer getHttpStatusCode(Exception ex) {
        if (ex instanceof ToolingApiException) {
            ToolingApiException toolingApiException = (ToolingApiException) ex;
            if (toolingApiException.statusCode != null) {
                return toolingApiException.statusCode;
            }
        }

        Matcher matcher = Pattern.compile('http\\s+(\\d{3})')
            .matcher(normalise(ex == null ? null : ex.getMessage()));

        if (!matcher.find()) {
            return null;
        }

        try {
            return Integer.valueOf(matcher.group(1));
        } catch (Exception parseException) {
            return null;
        }
    }

    private static String sanitiseText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String output = value.trim();
        output = output.replaceAll(
            '(?is)-----BEGIN[^-]+-----.*?-----END[^-]+-----',
            '[REDACTED_KEY_MATERIAL]'
        );
        output = output.replaceAll(
            '(?i)authorization\\s*[:=]\\s*[^\\s,;]+',
            'authorization=[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)bearer\\s+[A-Za-z0-9._-]+',
            'bearer [REDACTED]'
        );
        output = output.replaceAll(
            '(?i)private[_-]?key\\s*[:=]\\s*[^\\s,;]+',
            'private key redacted'
        );
        output = output.replaceAll(
            '(?i)access[_-]?token\\s*[:=]\\s*[^\\s,;]+',
            'access token redacted'
        );
        output = output.replaceAll(
            '(?i)refresh[_-]?token\\s*[:=]\\s*[^\\s,;]+',
            'refresh token redacted'
        );
        output = output.replaceAll(
            '(?i)session[_-]?id\\s*[:=]\\s*[^\\s,;]+',
            'session id redacted'
        );
        output = output.replaceAll(
            '(?i)client[_-]?secret\\s*[:=]\\s*[^\\s,;]+',
            'client secret redacted'
        );
        output = output.replaceAll(
            '(?i)password\\s*[:=]\\s*[^\\s,;]+',
            'password=[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)secret\\s*[:=]\\s*[^\\s,;]+',
            'secret=[REDACTED]'
        );
        output = output.replaceAll(
            '00D[A-Za-z0-9]{12,15}![A-Za-z0-9._-]+',
            '[REDACTED_SESSION_ID]'
        );
        output = output.replaceAll(
            '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b',
            '[REDACTED IP]'
        );
        return SecurityIpAddressSanitizer.redact(output).left(30000);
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

    private static String formatBoolean(Boolean value) {
        if (value == true) {
            return 'Yes';
        }

        if (value == false) {
            return 'No';
        }

        return 'Not captured';
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
