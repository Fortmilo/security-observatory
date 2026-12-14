public inherited sharing class CertificateScanner {
    private static final String TOOLING_QUERY_PATH = '/services/data/v66.0/tooling/query/?q=';
    private static final String CERTIFICATE_DESCRIBE_PATH = '/services/data/v66.0/tooling/sobjects/Certificate/describe';
    private static final String CLASSIFICATION_NAMED_CREDENTIAL_MISSING = SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
    private static final String CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED = SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED;
    private static final String CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS = SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS;
    private static final String CLASSIFICATION_UNAVAILABLE = SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE;
    private static final String CLASSIFICATION_UNKNOWN = SecurityToolingPreflightService.CLASSIFICATION_UNKNOWN;
    private static final String SECTION = 'Certificates';
    private static final String SOURCE_OBJECT_API_NAME = 'Certificate';
    private static final String TOTAL_METRIC_KEY = 'certificate.total_count';
    private static final String EXPIRING_30_METRIC_KEY = 'certificate.expiring_30_days_count';
    private static final String EXPIRING_90_METRIC_KEY = 'certificate.expiring_90_days_count';
    private static final String EXPIRED_METRIC_KEY = 'certificate.expired_count';
    private static final String EXPIRED_RULE_KEY = 'certificate.expired';
    private static final String EXPIRING_RULE_KEY = 'certificate.expiring';
    private static final String AVAILABILITY_RULE_KEY = 'certificate.availability';
    private static final Integer MAX_CERTIFICATE_ROWS = 5000;
    private static final Integer MAX_DETAIL_ROWS = 2000;
    private static final Integer MAX_FINDINGS = 1000;

    @TestVisible
    private static CertificateData testCertificateData;
    @TestVisible
    private static Boolean forceAsyncCollectionForTest = false;

    public class CertificateScannerException extends Exception {
    }
    private class ToolingApiException extends Exception {
        Integer statusCode;
    }

    public class CertificateData {
        public List<CertificateRecord> certificates = new List<CertificateRecord>();
        public List<String> selectedFields = new List<String>();
        public Boolean hadError = false;
        public String errorMessage;
        public Boolean calloutBlockedByPendingDml = false;
        public Boolean toolingUnavailable = false;
        public String availabilityClassification;
        public Integer availabilityHttpStatusCode;
    }

    public class CertificateRecord {
        public String certificateId;
        public String developerName;
        public String masterLabel;
        public Date expirationDate;
        public String keySize;
        public String certificateType;
        public Boolean isActive;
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

    public static CertificateData collectCertificateData() {
        return collectToolingCertificateData(null);
    }

    public static void scanWithCertificateData(
        Id securityScanId,
        CertificateData data
    ) {
        runScanWithData(securityScanId, data);
    }

    private static void runScan(
        Id securityScanId,
        Boolean allowAsyncFallback,
        SecurityToolingPreflightService.PreflightResult preflightResult
    ) {
        if (securityScanId == null) {
            throw new CertificateScannerException(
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

        if (
            Test.isRunningTest() &&
            forceAsyncCollectionForTest &&
            allowAsyncFallback
        ) {
            System.enqueueJob(new CertificateCalloutQueueable(securityScanId));
            return;
        }

        CertificateData data = collectToolingCertificateData(preflightResult);

        if (allowAsyncFallback && data.calloutBlockedByPendingDml) {
            System.enqueueJob(new CertificateCalloutQueueable(securityScanId));
            SecurityObservatoryLogger.warning(
                'CertificateScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Certificate Tooling API collection deferred to a fresh queueable transaction. Reason=' +
                sanitiseText(data.errorMessage)
            );
            return;
        }

        runScanWithData(securityScanId, data);
    }

    private static void runScanWithData(
        Id securityScanId,
        CertificateData data
    ) {
        if (securityScanId == null) {
            throw new CertificateScannerException(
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
        CertificateData safeData = data == null ? new CertificateData() : data;

        CertificateSummary summary = buildSummary(safeData);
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
                'CertificateScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Certificate scanner completed with Tooling API error. Error=' +
                sanitiseText(safeData.errorMessage)
            );
        } else {
            SecurityObservatoryLogger.info(
                'CertificateScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Certificate scanner completed. Certificates=' +
                    summary.totalCount +
                    '; Expiring30=' +
                    summary.expiring30DaysCount +
                    '; Expiring90=' +
                    summary.expiring90DaysCount +
                    '; Expired=' +
                    summary.expiredCount +
                    '; MetricsInserted=' +
                    metricsInserted +
                    '; DetailRowsInserted=' +
                    detailRowsInserted +
                    '; FindingsInserted=' +
                    findingsInserted
            );
        }
    }

    private class CertificateCalloutQueueable implements Queueable, Database.AllowsCallouts {
        private Id securityScanId;

        CertificateCalloutQueueable(Id securityScanId) {
            this.securityScanId = securityScanId;
        }

        public void execute(QueueableContext context) {
            runScan(securityScanId, false, null);
        }
    }

    private class CertificateSummary {
        Integer totalCount = 0;
        Integer expiring30DaysCount = 0;
        Integer expiring90DaysCount = 0;
        Integer expiredCount = 0;
    }

    private static CertificateData collectToolingCertificateData(
        SecurityToolingPreflightService.PreflightResult providedPreflightResult
    ) {
        if (Test.isRunningTest() && testCertificateData != null) {
            return testCertificateData;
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

        CertificateData data = new CertificateData();

        try {
            Set<String> availableFields = describeCertificateFields();
            List<String> selectedFields = buildCertificateSelectFields(
                availableFields
            );
            data.selectedFields.addAll(selectedFields);

            String queryText =
                'SELECT ' +
                String.join(selectedFields, ', ') +
                ' FROM Certificate LIMIT ' +
                MAX_CERTIFICATE_ROWS;
            Map<String, Object> payload = runToolingQuery(queryText);

            for (Object rowObject : getRecords(payload)) {
                data.certificates.add(toCertificateRecord(asMap(rowObject)));
            }
        } catch (Exception ex) {
            data.hadError = true;
            data.errorMessage = sanitiseText(ex.getMessage());
            data.calloutBlockedByPendingDml = isPendingDmlCalloutError(ex);
            if (!data.calloutBlockedByPendingDml) {
                captureAvailabilityOutcome(data, ex);
            }
        }

        return data;
    }

    private static CertificateData buildUnavailableDataFromPreflight(
        SecurityToolingPreflightService.PreflightResult preflightResult
    ) {
        CertificateData data = new CertificateData();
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

    private static Set<String> describeCertificateFields() {
        Map<String, Object> payload = runToolingGet(CERTIFICATE_DESCRIBE_PATH);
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
                'Certificate Tooling API describe did not expose required field Id.'
            );
        }

        return fieldNames;
    }

    private static List<String> buildCertificateSelectFields(
        Set<String> availableFields
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        List<String> optionalFields = new List<String>{
            'DeveloperName',
            'MasterLabel',
            'ExpirationDate',
            'KeySize',
            'CertificateType',
            'IsActive',
            'OptionsIsActiveCert',
            'CreatedDate'
        };

        for (String fieldName : optionalFields) {
            if (availableFields.contains(fieldName)) {
                selectedFields.add(fieldName);
            }
        }

        return selectedFields;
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

    private static CertificateRecord toCertificateRecord(
        Map<String, Object> row
    ) {
        CertificateRecord certificateRecord = new CertificateRecord();
        certificateRecord.certificateId = sanitiseText(readString(row, 'Id'));
        certificateRecord.developerName = sanitiseText(
            readString(row, 'DeveloperName')
        );
        certificateRecord.masterLabel = sanitiseText(
            readString(row, 'MasterLabel')
        );
        certificateRecord.expirationDate = readDate(row, 'ExpirationDate');
        certificateRecord.keySize = sanitiseText(readString(row, 'KeySize'));
        certificateRecord.certificateType = sanitiseText(
            readString(row, 'CertificateType')
        );
        certificateRecord.isActive = readBoolean(row, 'IsActive');

        if (certificateRecord.isActive == null) {
            certificateRecord.isActive = readBoolean(
                row,
                'OptionsIsActiveCert'
            );
        }

        certificateRecord.createdDate = sanitiseText(
            readString(row, 'CreatedDate')
        );
        return certificateRecord;
    }

    private static CertificateSummary buildSummary(CertificateData data) {
        CertificateSummary summary = new CertificateSummary();
        List<CertificateRecord> certificates = data == null ||
            data.certificates == null
            ? new List<CertificateRecord>()
            : data.certificates;

        summary.totalCount = certificates.size();

        for (CertificateRecord certificateRecord : certificates) {
            if (isExpired(certificateRecord)) {
                summary.expiredCount++;
            }

            if (isExpiringWithinDays(certificateRecord, 30)) {
                summary.expiring30DaysCount++;
            }

            if (isExpiringWithinDays(certificateRecord, 90)) {
                summary.expiring90DaysCount++;
            }
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        CertificateSummary summary,
        CertificateData data
    ) {
        if (hasAvailabilityIssue(data)) {
            return 0;
        }

        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                TOTAL_METRIC_KEY,
                'Certificates',
                Decimal.valueOf(summary.totalCount),
                summary.totalCount > 0 ? 'Info' : 'None',
                200,
                data
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXPIRING_30_METRIC_KEY,
                'Certificates Expiring in 30 Days',
                Decimal.valueOf(summary.expiring30DaysCount),
                summary.expiring30DaysCount > 0 ? 'High' : 'None',
                201,
                data
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXPIRING_90_METRIC_KEY,
                'Certificates Expiring in 90 Days',
                Decimal.valueOf(summary.expiring90DaysCount),
                summary.expiring90DaysCount > 0 ? 'Medium' : 'None',
                202,
                data
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXPIRED_METRIC_KEY,
                'Expired Certificates',
                Decimal.valueOf(summary.expiredCount),
                summary.expiredCount > 0 ? 'High' : 'None',
                203,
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
        Decimal value,
        String severity,
        Integer displayOrder,
        CertificateData data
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
        metric.Recommendation__c = 'Review certificate expiry and ownership manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
        return metric;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        CertificateData data
    ) {
        List<Security_Scan_Detail__c> detailRows = new List<Security_Scan_Detail__c>();
        if (hasAvailabilityIssue(data)) {
            detailRows.add(
                buildAvailabilityDetailRow(securityScanId, scanDate, data)
            );
            Database.insert(detailRows, AccessLevel.USER_MODE);
            return detailRows.size();
        }

        List<CertificateRecord> safeCertificates = data == null ||
            data.certificates == null
            ? new List<CertificateRecord>()
            : data.certificates;

        for (CertificateRecord certificateRecord : safeCertificates) {
            addRiskDetailRows(
                detailRows,
                securityScanId,
                scanDate,
                certificateRecord
            );
        }

        for (CertificateRecord certificateRecord : safeCertificates) {
            addDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                certificateRecord,
                TOTAL_METRIC_KEY,
                'Certificate Inventory'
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
        CertificateRecord certificateRecord
    ) {
        if (isExpired(certificateRecord)) {
            addDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                certificateRecord,
                EXPIRED_METRIC_KEY,
                'Expired Certificate'
            );
            return;
        }

        if (isExpiringWithinDays(certificateRecord, 30)) {
            addDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                certificateRecord,
                EXPIRING_30_METRIC_KEY,
                'Certificate Expiring in 30 Days'
            );
            addDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                certificateRecord,
                EXPIRING_90_METRIC_KEY,
                'Certificate Expiring in 90 Days'
            );
            return;
        }

        if (isExpiringWithinDays(certificateRecord, 90)) {
            addDetailRow(
                detailRows,
                securityScanId,
                scanDate,
                certificateRecord,
                EXPIRING_90_METRIC_KEY,
                'Certificate Expiring in 90 Days'
            );
        }
    }

    private static void addDetailRow(
        List<Security_Scan_Detail__c> detailRows,
        Id securityScanId,
        Date scanDate,
        CertificateRecord certificateRecord,
        String metricKey,
        String detailType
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
            certificateRecord
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = shouldCreateFinding(certificateRecord)
            ? buildFindingKey(certificateRecord)
            : null;
        detail.DetailType__c = detailType;
        detail.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        detail.SourceRecordId__c = certificateRecord == null
            ? null
            : certificateRecord.certificateId;
        detail.SourceRecordName__c = getCertificateName(certificateRecord);
        detail.Status__c = getCertificateStatus(certificateRecord).left(255);
        detail.LastObservedAt__c = System.now();
        detail.Count__c = getDaysUntilExpiry(certificateRecord);
        detail.Platform__c = buildCertificateSummaryText(certificateRecord)
            .left(255);
        detail.Application__c = buildCertificateCreatedText(certificateRecord)
            .left(255);
        detail.ApiType__c = getCertificateType(certificateRecord).left(80);
        detail.RiskLevel__c = getSeverity(certificateRecord);
        detail.Evidence__c = buildEvidence(certificateRecord);
        detail.Recommendation__c = buildRecommendation(certificateRecord);
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        detailRows.add(detail);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        CertificateData data
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        if (hasAvailabilityIssue(data)) {
            findings.add(
                buildAvailabilityFinding(securityScanId, scanDate, data)
            );
            Database.insert(findings, AccessLevel.USER_MODE);
            return findings.size();
        }

        List<CertificateRecord> safeCertificates = data == null ||
            data.certificates == null
            ? new List<CertificateRecord>()
            : data.certificates;

        for (CertificateRecord certificateRecord : safeCertificates) {
            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            if (!shouldCreateFinding(certificateRecord)) {
                continue;
            }

            findings.add(
                buildFinding(securityScanId, scanDate, certificateRecord)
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

    private static Security_Finding__c buildFinding(
        Id securityScanId,
        Date scanDate,
        CertificateRecord certificateRecord
    ) {
        String severity = getSeverity(certificateRecord);

        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildFindingKey(certificateRecord);
        finding.FindingFingerprint__c = buildCertificateFingerprint(
            certificateRecord
        );
        finding.Title__c = (getFindingTitlePrefix(certificateRecord) +
            ': ' +
            getCertificateName(certificateRecord))
            .left(255);
        finding.Category__c = 'Certificate';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildEvidence(certificateRecord);
        finding.Recommendation__c = buildRecommendation(certificateRecord);
        finding.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        finding.SourceRecordId__c = certificateRecord == null
            ? null
            : certificateRecord.certificateId;
        finding.SourceRecordName__c = getCertificateName(certificateRecord);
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

    private static Security_Scan_Detail__c buildAvailabilityDetailRow(
        Id securityScanId,
        Date scanDate,
        CertificateData data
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
        detail.DetailType__c = 'Certificate Availability';
        detail.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        detail.SourceRecordName__c = 'Certificate inventory';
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
        CertificateData data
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
        finding.Category__c = 'Certificate';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildAvailabilityEvidence(data);
        finding.Recommendation__c = buildAvailabilityRecommendation(data);
        finding.SourceObjectApiName__c = SOURCE_OBJECT_API_NAME;
        finding.SourceRecordName__c = 'Certificate inventory';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Boolean shouldCreateFinding(
        CertificateRecord certificateRecord
    ) {
        String severity = getSeverity(certificateRecord);
        return severity == 'High' || severity == 'Medium';
    }

    private static Boolean hasAvailabilityIssue(CertificateData data) {
        return data != null && data.toolingUnavailable == true;
    }

    private static String getSeverity(CertificateRecord certificateRecord) {
        if (
            isExpired(certificateRecord) ||
            isExpiringWithinDays(certificateRecord, 30)
        ) {
            return 'High';
        }

        if (isExpiringWithinDays(certificateRecord, 90)) {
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

    private static String getAvailabilitySeverity(CertificateData data) {
        String classification = getAvailabilityClassification(data);

        if (
            classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING ||
            classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED ||
            classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS
        ) {
            return 'Medium';
        }

        return 'Medium';
    }

    private static String getAvailabilityClassification(CertificateData data) {
        return String.isBlank(
                data == null ? null : data.availabilityClassification
            )
            ? CLASSIFICATION_UNAVAILABLE
            : data.availabilityClassification;
    }

    private static String getAvailabilityStatusLabel(CertificateData data) {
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

    private static String buildAvailabilityFindingTitle(CertificateData data) {
        String classification = getAvailabilityClassification(data);

        if (classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING) {
            return 'Certificate self-callout setup is incomplete';
        }

        if (classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED) {
            return 'Certificate self-callout requires principal re-authentication';
        }

        if (classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS) {
            return 'Certificate self-callout access requires review';
        }

        return 'Certificate data availability requires review';
    }

    private static String buildAvailabilityEvidence(CertificateData data) {
        List<String> evidenceParts = new List<String>{
            'Certificate Tooling API evidence is unavailable through Named Credential Security_Observatory_Self.'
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
            'The scanner skipped Certificate Tooling API collection and did not store certificate.total_count or certificate.expired_count as observed values.'
        );

        return sanitiseText(String.join(evidenceParts, ' ')).left(30000);
    }

    private static String buildAvailabilityRecommendation(
        CertificateData data
    ) {
        String classification = getAvailabilityClassification(data);

        if (classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING) {
            return 'Configure Security_Observatory_Self Named Credential and External Credential principal access, then rerun certificate scanning. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED) {
            return 'Review the Security_Observatory_Self External Credential principal authentication, then rerun certificate scanning if appropriate. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS) {
            return 'Review Security_Observatory_Self access and External Credential principal permissions before rerunning certificate scanning. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        return 'Review Named Credential Security_Observatory_Self access before relying on certificate inventory evidence. This recommendation is advisory; the Observatory does not change org configuration.';
    }

    private static Boolean isExpired(CertificateRecord certificateRecord) {
        Integer daysUntilExpiry = getDaysUntilExpiry(certificateRecord);
        return daysUntilExpiry != null && daysUntilExpiry < 0;
    }

    private static Boolean isExpiringWithinDays(
        CertificateRecord certificateRecord,
        Integer days
    ) {
        Integer daysUntilExpiry = getDaysUntilExpiry(certificateRecord);
        return daysUntilExpiry != null &&
            daysUntilExpiry >= 0 &&
            daysUntilExpiry <= days;
    }

    private static Integer getDaysUntilExpiry(
        CertificateRecord certificateRecord
    ) {
        if (
            certificateRecord == null ||
            certificateRecord.expirationDate == null
        ) {
            return null;
        }

        return Date.today().daysBetween(certificateRecord.expirationDate);
    }

    private static String getCertificateStatus(
        CertificateRecord certificateRecord
    ) {
        Integer daysUntilExpiry = getDaysUntilExpiry(certificateRecord);

        if (daysUntilExpiry == null) {
            return 'Expiry not captured';
        }

        if (daysUntilExpiry < 0) {
            return 'Expired ' + Math.abs(daysUntilExpiry) + ' days ago';
        }

        if (daysUntilExpiry == 0) {
            return 'Expires today';
        }

        if (daysUntilExpiry <= 30) {
            return 'Expires in ' + daysUntilExpiry + ' days';
        }

        if (daysUntilExpiry <= 90) {
            return 'Expires in ' + daysUntilExpiry + ' days';
        }

        return 'Valid beyond 90 days';
    }

    private static String getFindingTitlePrefix(
        CertificateRecord certificateRecord
    ) {
        if (isExpired(certificateRecord)) {
            return 'Expired certificate';
        }

        return 'Certificate nearing expiry';
    }

    private static String getCertificateName(
        CertificateRecord certificateRecord
    ) {
        return firstNonBlank(
                certificateRecord == null
                    ? null
                    : certificateRecord.masterLabel,
                certificateRecord == null
                    ? null
                    : certificateRecord.developerName,
                certificateRecord == null
                    ? null
                    : certificateRecord.certificateId,
                'Unknown Certificate'
            )
            .left(255);
    }

    private static String getCertificateType(
        CertificateRecord certificateRecord
    ) {
        return firstNonBlank(
            certificateRecord == null
                ? null
                : certificateRecord.certificateType,
            null,
            null,
            'Certificate'
        );
    }

    private static String buildCertificateSummaryText(
        CertificateRecord certificateRecord
    ) {
        return sanitiseText(
            'Active=' +
                formatBoolean(
                    certificateRecord == null
                        ? null
                        : certificateRecord.isActive
                ) +
                '; Key Size=' +
                firstNonBlank(
                    certificateRecord == null
                        ? null
                        : certificateRecord.keySize,
                    null,
                    null,
                    'Not captured'
                ) +
                '; Expires=' +
                formatDate(
                    certificateRecord == null
                        ? null
                        : certificateRecord.expirationDate
                )
        );
    }

    private static String buildCertificateCreatedText(
        CertificateRecord certificateRecord
    ) {
        return sanitiseText(
            'Created=' +
            firstNonBlank(
                certificateRecord == null
                    ? null
                    : certificateRecord.createdDate,
                null,
                null,
                'Not captured'
            )
        );
    }

    private static String buildEvidence(CertificateRecord certificateRecord) {
        return sanitiseText(
                'Certificate=' +
                    getCertificateName(certificateRecord) +
                    '; Expiration Date=' +
                    formatDate(
                        certificateRecord == null
                            ? null
                            : certificateRecord.expirationDate
                    ) +
                    '; Days Until Expiry=' +
                    String.valueOf(getDaysUntilExpiry(certificateRecord)) +
                    '; Status=' +
                    getCertificateStatus(certificateRecord) +
                    '; Active=' +
                    formatBoolean(
                        certificateRecord == null
                            ? null
                            : certificateRecord.isActive
                    ) +
                    '; Key Size=' +
                    firstNonBlank(
                        certificateRecord == null
                            ? null
                            : certificateRecord.keySize,
                        null,
                        null,
                        'Not captured'
                    ) +
                    '; Type=' +
                    getCertificateType(certificateRecord) +
                    '. Certificate bodies, private key material, raw headers, tokens, session identifiers and secrets are not stored.'
            )
            .left(30000);
    }

    private static String buildRecommendation(
        CertificateRecord certificateRecord
    ) {
        if (isExpired(certificateRecord)) {
            return 'Review expired certificate ownership and expiry context manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (isExpiringWithinDays(certificateRecord, 90)) {
            return 'Review certificate expiry timing and ownership manually in Salesforce Setup before expiry. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        return 'Review certificate ownership and expiry manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
    }

    private static String buildMetricEvidence(CertificateData data) {
        String evidence = 'Certificate metrics generated through Tooling API using Named Credential Security_Observatory_Self.';

        if (
            data != null &&
            data.selectedFields != null &&
            !data.selectedFields.isEmpty()
        ) {
            evidence +=
                ' Queried fields=' +
                String.join(data.selectedFields, ', ') +
                '.';
        }

        evidence += ' Certificate bodies, private key material, raw headers, tokens, session identifiers and secrets are not stored.';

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

    private static String buildFindingKey(CertificateRecord certificateRecord) {
        String prefix = isExpired(certificateRecord)
            ? EXPIRED_RULE_KEY
            : EXPIRING_RULE_KEY;
        return prefix +
            ':' +
            buildCertificateFingerprint(certificateRecord).left(24);
    }

    private static String buildAvailabilityFindingKey(CertificateData data) {
        return AVAILABILITY_RULE_KEY +
            ':' +
            buildAvailabilityFingerprint(data).left(24);
    }

    private static String buildAvailabilityDetailKey(
        Id securityScanId,
        CertificateData data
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

    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        CertificateRecord certificateRecord
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            buildCertificateFingerprint(certificateRecord);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String buildCertificateFingerprint(
        CertificateRecord certificateRecord
    ) {
        String source =
            getCertificateName(certificateRecord) +
            '|' +
            String.valueOf(
                certificateRecord == null
                    ? null
                    : certificateRecord.certificateId
            ) +
            '|' +
            formatDate(
                certificateRecord == null
                    ? null
                    : certificateRecord.expirationDate
            ) +
            '|' +
            getCertificateStatus(certificateRecord);

        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildAvailabilityFingerprint(CertificateData data) {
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

    private static String readString(
        Map<String, Object> row,
        String fieldName
    ) {
        Object value = row == null ? null : row.get(fieldName);
        return value == null ? null : String.valueOf(value);
    }

    private static Date readDate(Map<String, Object> row, String fieldName) {
        Object value = row == null ? null : row.get(fieldName);

        if (value == null) {
            return null;
        }

        if (value instanceof Date) {
            return (Date) value;
        }

        String textValue = String.valueOf(value).trim();

        if (String.isBlank(textValue)) {
            return null;
        }

        if (textValue.length() >= 10) {
            textValue = textValue.left(10);
        }

        try {
            return Date.valueOf(textValue);
        } catch (Exception ex) {
            throw new ToolingApiException(
                'Unable to parse date field ' + fieldName + '.'
            );
        }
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

    private static Boolean isPendingDmlCalloutError(Exception ex) {
        String message = normalise(ex == null ? null : ex.getMessage());
        return message.contains('uncommitted work pending') ||
            message.contains('commit or rollback before calling out');
    }

    private static void captureAvailabilityOutcome(
        CertificateData data,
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

        return httpStatusCode == null
            ? CLASSIFICATION_UNAVAILABLE
            : CLASSIFICATION_UNAVAILABLE;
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
            '[REDACTED_CERTIFICATE_MATERIAL]'
        );
        output = output.replaceAll(
            '(?i)private[_-]?key\\s*[:=]\\s*[^\\s,;]+',
            'private key redacted'
        );
        output = output.replaceAll(
            '(?i)fingerprint\\s*[:=]\\s*[^\\s,;]+',
            'fingerprint=[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)serial(number)?\\s*[:=]\\s*[^\\s,;]+',
            'serial=[REDACTED]'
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

    private static String formatDate(Date value) {
        return value == null ? 'Not captured' : String.valueOf(value);
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
