public inherited sharing class HealthCheckScanner {
    private static final String TOOLING_QUERY_PATH = '/services/data/v66.0/tooling/query/?q=';
    private static final String CLASSIFICATION_NAMED_CREDENTIAL_MISSING = SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
    private static final String CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED = SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED;
    private static final String CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS = SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS;
    private static final String CLASSIFICATION_UNAVAILABLE = SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE;
    private static final String CLASSIFICATION_UNKNOWN = SecurityToolingPreflightService.CLASSIFICATION_UNKNOWN;
    private static final String METRIC_SECTION = 'Overview';
    private static final String DETAIL_SECTION = 'Health Check';
    private static final String FINDING_CATEGORY = 'Health Check';
    private static final String SCORE_METRIC_KEY = 'healthcheck.score';
    private static final String RISK_COUNT_METRIC_KEY = 'healthcheck.risk_count';
    private static final String HIGH_RISK_COUNT_METRIC_KEY = 'healthcheck.high_risk_count';
    private static final String INFORMATIONAL_REVIEW_COUNT_METRIC_KEY = 'healthcheck.informational_review_count';
    private static final String EVALUATED_SETTINGS_DETAIL_KEY = 'healthcheck.evaluated_settings';
    private static final String RISK_FINDING_RULE_KEY = 'healthcheck.risk';
    private static final String AVAILABILITY_FINDING_RULE_KEY = 'healthcheck.availability';
    private static final String COUNT_SEMANTICS_MARKER = 'HC_COUNT_SEMANTICS=NONCOMPLIANT_V2';
    private static final String BASELINE_CONTEXT_PREFIX = 'HC_BASELINE_CONTEXT=';
    private static final String CLASSIFICATION_SOURCE_LIMITED = 'SOURCE_CLASSIFICATION_LIMITED';
    private static final Integer MAX_RISK_ROWS = 5000;
    private static final Integer MAX_DETAIL_ROWS = 1000;
    private static final Integer MAX_FINDINGS = 1000;

    @TestVisible
    private static HealthCheckData testHealthCheckData;
    @TestVisible
    private static Boolean forceAsyncCollectionForTest = false;

    public class HealthCheckScannerException extends Exception {
    }
    private class ToolingApiException extends Exception {
        Integer statusCode;
    }

    public class HealthCheckData {
        public Decimal score;
        public String baselineContext = 'UNKNOWN';
        public List<RiskRecord> risks = new List<RiskRecord>();
        public Boolean risksCollected = true;
        public Boolean hadError = false;
        public String errorMessage;
        public String scoreIssueMessage;
        public String riskIssueMessage;
        public Boolean limitedRiskEvidence = false;
        public Boolean calloutBlockedByPendingDml = false;
        public String availabilityClassification;
        public Integer availabilityHttpStatusCode;
    }

    public class RiskRecord {
        public String durableId;
        public String setting;
        public String settingGroup;
        public String orgValue;
        public String standardValue;
        public String riskType;
        public String settingRiskCategory;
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

    private static void runScan(
        Id securityScanId,
        Boolean allowAsyncFallback,
        SecurityToolingPreflightService.PreflightResult preflightResult
    ) {
        if (securityScanId == null) {
            throw new HealthCheckScannerException(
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
            System.enqueueJob(new HealthCheckCalloutQueueable(securityScanId));
            return;
        }

        HealthCheckData data = collectHealthCheckData(preflightResult);

        if (allowAsyncFallback && data.calloutBlockedByPendingDml) {
            System.enqueueJob(new HealthCheckCalloutQueueable(securityScanId));
            SecurityObservatoryLogger.warning(
                'HealthCheckScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Health Check Tooling API collection deferred to a fresh queueable transaction. Reason=' +
                sanitiseText(data.errorMessage)
            );
            return;
        }

        HealthCheckSummary summary = buildSummary(data);

        SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
            'health_check',
            7
        );
        List<Integer> capacityCounts = new List<Integer>{ 0, 0 };

        Integer metricsInserted = insertMetrics(
            securityScanId,
            scanDate,
            summary,
            data
        );
        Integer detailRowsInserted = insertDetailRows(
            securityScanId,
            scanDate,
            data,
            capacityCounts
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            data,
            capacityCounts
        );

        if (capacityCounts[1] > 0) {
            Database.insert(
                SecurityScanDmlHeadroomService.buildCapacityCoverageDetail(
                    securityScanId,
                    'health_check',
                    DETAIL_SECTION,
                    capacityCounts[0],
                    capacityCounts[1]
                ),
                AccessLevel.USER_MODE
            );
        }

        if (data.hadError) {
            SecurityObservatoryLogger.warning(
                'HealthCheckScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Health Check scanner completed with Tooling API error. Error=' +
                sanitiseText(data.errorMessage)
            );
        } else {
            SecurityObservatoryLogger.info(
                'HealthCheckScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Health Check scanner completed. Score=' +
                    formatMetricValueForLog(summary.score) +
                    '; Risks=' +
                    formatMetricValueForLog(summary.riskCount) +
                    '; HighRisks=' +
                    formatMetricValueForLog(summary.highRiskCount) +
                    '; MetricsInserted=' +
                    metricsInserted +
                    '; DetailRowsInserted=' +
                    detailRowsInserted +
                    '; FindingsInserted=' +
                    findingsInserted
            );
        }
    }

    private class HealthCheckCalloutQueueable implements Queueable, Database.AllowsCallouts {
        private Id securityScanId;

        HealthCheckCalloutQueueable(Id securityScanId) {
            this.securityScanId = securityScanId;
        }

        public void execute(QueueableContext context) {
            runScan(securityScanId, false, null);
        }
    }

    private class HealthCheckSummary {
        Decimal score;
        Integer evaluatedCount;
        Integer noncompliantCount;
        Integer informationalReviewCount;
        Integer unknownCategoryCount;
        Integer unknownStatusCount;
        Integer riskCount;
        Integer highRiskCount;
    }

    private static HealthCheckData collectHealthCheckData() {
        return collectHealthCheckData(null);
    }

    private static HealthCheckData collectHealthCheckData(
        SecurityToolingPreflightService.PreflightResult providedPreflightResult
    ) {
        if (Test.isRunningTest() && testHealthCheckData != null) {
            return testHealthCheckData;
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

        HealthCheckData data = new HealthCheckData();
        data.risksCollected = false;

        try {
            Map<String, Object> scorePayload = runToolingQuery(
                'SELECT Id, Score, CustomBaselineId FROM SecurityHealthCheck LIMIT 1'
            );
            List<Object> scoreRows = getRecords(scorePayload);

            if (!scoreRows.isEmpty()) {
                Map<String, Object> scoreRow = asMap(scoreRows[0]);
                data.score = readDecimal(scoreRow, 'Score');
                if (scoreRow.containsKey('CustomBaselineId')) {
                    data.baselineContext = classifyBaselineContext(
                        scoreRow.get('CustomBaselineId')
                    );
                }

                if (
                    data.score != null && (data.score < 0 || data.score > 100)
                ) {
                    data.score = null;
                    data.scoreIssueMessage = appendMessage(
                        data.scoreIssueMessage,
                        'SecurityHealthCheck returned a score outside 0 to 100.'
                    );
                }

                if (
                    data.score == null && String.isBlank(data.scoreIssueMessage)
                ) {
                    data.scoreIssueMessage = appendMessage(
                        data.scoreIssueMessage,
                        'SecurityHealthCheck returned no numeric score value.'
                    );
                }
            } else {
                data.scoreIssueMessage = appendMessage(
                    data.scoreIssueMessage,
                    'SecurityHealthCheck returned no score rows.'
                );
            }
        } catch (Exception ex) {
            data.hadError = true;
            data.errorMessage = appendMessage(
                data.errorMessage,
                ex.getMessage()
            );
            data.scoreIssueMessage = appendMessage(
                data.scoreIssueMessage,
                ex.getMessage()
            );
            data.calloutBlockedByPendingDml =
                data.calloutBlockedByPendingDml || isPendingDmlCalloutError(ex);
            captureAvailabilityOutcome(data, ex);
        }

        if (data.calloutBlockedByPendingDml) {
            return data;
        }

        try {
            String riskQuery = 'SELECT DurableId, RiskType, Setting, SettingGroup, SettingRiskCategory, OrgValue, StandardValue FROM SecurityHealthCheckRisks';
            Map<String, Object> risksPayload = runToolingQuery(riskQuery);

            List<Object> riskRows = getRecords(risksPayload);
            if (riskRows.size() > MAX_RISK_ROWS) {
                throw new ToolingApiException(
                    'Tooling API query exceeded the Health Check row limit.'
                );
            }
            for (Object riskRowObject : riskRows) {
                RiskRecord risk = toRiskRecord(asMap(riskRowObject));
                data.risks.add(risk);
            }
            data.risksCollected = true;
        } catch (Exception ex) {
            data.hadError = true;
            data.errorMessage = appendMessage(
                data.errorMessage,
                ex.getMessage()
            );
            data.riskIssueMessage = appendMessage(
                data.riskIssueMessage,
                ex.getMessage()
            );
            data.calloutBlockedByPendingDml =
                data.calloutBlockedByPendingDml || isPendingDmlCalloutError(ex);
            captureAvailabilityOutcome(data, ex);
        }

        return data;
    }

    private static HealthCheckData buildUnavailableDataFromPreflight(
        SecurityToolingPreflightService.PreflightResult preflightResult
    ) {
        HealthCheckData data = new HealthCheckData();
        data.risksCollected = false;
        data.hadError = true;
        data.availabilityClassification = firstNonBlank(
            preflightResult == null ? null : preflightResult.classification,
            null,
            null,
            CLASSIFICATION_UNKNOWN
        );
        data.availabilityHttpStatusCode = preflightResult == null
            ? null
            : preflightResult.httpStatusCode;

        String safeMessage = sanitiseText(
            firstNonBlank(
                preflightResult == null ? null : preflightResult.safeMessage,
                null,
                null,
                'Tooling API evidence is unavailable because the Security Observatory self-callout is not configured, authorised, or reachable in this org.'
            )
        );
        data.errorMessage = safeMessage;
        data.scoreIssueMessage = safeMessage;
        data.riskIssueMessage = safeMessage;
        return data;
    }

    private static Map<String, Object> runToolingQuery(String queryText) {
        HttpRequest request = new HttpRequest();
        request.setMethod('GET');
        request.setEndpoint(
            SecuritySelfCalloutEndpoint.calloutPrefix() +
                TOOLING_QUERY_PATH +
                encodeToolingQuery(queryText)
        );
        request.setTimeout(20000);

        HttpResponse response = new Http().send(request);
        Integer statusCode = response.getStatusCode();

        if (statusCode < 200 || statusCode > 299) {
            ToolingApiException apiException = new ToolingApiException(
                'Tooling API query failed with HTTP ' + statusCode + '.'
            );
            apiException.statusCode = statusCode;
            throw apiException;
        }

        Object payload = JSON.deserializeUntyped(response.getBody());

        if (!(payload instanceof Map<String, Object>)) {
            throw new ToolingApiException(
                'Tooling API query returned an unexpected payload.'
            );
        }

        return (Map<String, Object>) payload;
    }

    private static List<Object> getRecords(Map<String, Object> payload) {
        Object records = payload == null ? null : payload.get('records');

        if (records instanceof List<Object>) {
            List<Object> rows = (List<Object>) records;
            Decimal totalSize = readDecimal(payload, 'totalSize');
            if (
                payload.get('done') != true ||
                payload.get('queryLocator') != null ||
                totalSize == null ||
                totalSize != rows.size()
            ) {
                throw new ToolingApiException(
                    'Tooling API query returned incomplete result rows.'
                );
            }
            return rows;
        }

        if (payload != null && payload.containsKey('records')) {
            throw new ToolingApiException(
                'Tooling API query returned an unexpected records payload.'
            );
        }

        throw new ToolingApiException(
            'Tooling API query returned no records field.'
        );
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

    private static String classifyBaselineContext(Object baselineId) {
        if (!(baselineId instanceof String)) {
            return 'UNKNOWN';
        }

        String identifier = (String) baselineId;
        if (String.isBlank(identifier)) {
            return 'UNKNOWN';
        }
        return identifier == '0' ? 'STANDARD' : 'CUSTOM';
    }

    private static RiskRecord toRiskRecord(Map<String, Object> row) {
        RiskRecord risk = new RiskRecord();
        risk.durableId = sanitiseText(readString(row, 'DurableId'));
        risk.setting = sanitiseText(readString(row, 'Setting'));
        risk.settingGroup = sanitiseText(readString(row, 'SettingGroup'));
        risk.orgValue = sanitiseText(readString(row, 'OrgValue'));
        risk.standardValue = sanitiseText(readString(row, 'StandardValue'));
        risk.riskType = sanitiseText(readString(row, 'RiskType'));
        risk.settingRiskCategory = sanitiseText(
            readString(row, 'SettingRiskCategory')
        );
        return risk;
    }

    private static HealthCheckSummary buildSummary(HealthCheckData data) {
        HealthCheckSummary summary = new HealthCheckSummary();
        summary.score = data == null ? null : data.score;
        if (hasCollectedRisks(data)) {
            summary.evaluatedCount = data.risks.size();
            summary.noncompliantCount = 0;
            summary.informationalReviewCount = 0;
            summary.unknownCategoryCount = 0;
            summary.unknownStatusCount = 0;
            summary.riskCount = 0;
            summary.highRiskCount = 0;
            for (RiskRecord risk : data.risks) {
                if (!isKnownStatus(risk)) {
                    summary.unknownStatusCount++;
                } else if (isNoncompliant(risk)) {
                    summary.noncompliantCount++;
                }
                if (
                    isNoncompliant(risk) &&
                    getCategoryDisplay(risk) == 'Informational'
                ) {
                    summary.informationalReviewCount++;
                }
                if (getCategoryDisplay(risk) == 'Unknown') {
                    summary.unknownCategoryCount++;
                }
                if (shouldCreateFinding(risk)) {
                    summary.riskCount++;
                }
                if (shouldCreateFinding(risk) && getSeverity(risk) == 'High') {
                    summary.highRiskCount++;
                }
            }
            data.limitedRiskEvidence =
                summary.unknownStatusCount > 0 ||
                summary.unknownCategoryCount > 0;
            if (data.limitedRiskEvidence) {
                data.riskIssueMessage = appendMessage(
                    data.riskIssueMessage,
                    'Source classification is limited: unknown compliance statuses=' +
                        summary.unknownStatusCount +
                        '; settings with unknown categories=' +
                        summary.unknownCategoryCount +
                        '. These rows do not create risk findings.'
                );
            }
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        HealthCheckSummary summary,
        HealthCheckData data
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>();

        if (summary.score != null) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    SCORE_METRIC_KEY,
                    'Health Check Score',
                    'Percentage',
                    summary.score,
                    getScoreSeverity(summary.score),
                    120,
                    data,
                    summary
                )
            );
        }

        if (summary.riskCount != null) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    RISK_COUNT_METRIC_KEY,
                    'Finding-eligible Health Check risks',
                    'Count',
                    Decimal.valueOf(summary.riskCount),
                    summary.riskCount > 0 ? 'Medium' : 'None',
                    121,
                    data,
                    summary
                )
            );
        }

        if (summary.highRiskCount != null) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    HIGH_RISK_COUNT_METRIC_KEY,
                    'High-category Health Check risks',
                    'Count',
                    Decimal.valueOf(summary.highRiskCount),
                    summary.highRiskCount > 0 ? 'High' : 'None',
                    122,
                    data,
                    summary
                )
            );
        }

        if (summary.informationalReviewCount != null) {
            metrics.add(
                buildMetric(
                    securityScanId,
                    scanDate,
                    INFORMATIONAL_REVIEW_COUNT_METRIC_KEY,
                    'Health Check informational review',
                    'Count',
                    Decimal.valueOf(summary.informationalReviewCount),
                    'Info',
                    123,
                    data,
                    summary
                )
            );
        }

        if (!metrics.isEmpty()) {
            Database.insert(metrics, AccessLevel.USER_MODE);
        }

        return metrics.size();
    }

    private static Security_Metric__c buildMetric(
        Id securityScanId,
        Date scanDate,
        String metricKey,
        String metricLabel,
        String metricType,
        Decimal value,
        String severity,
        Integer displayOrder,
        HealthCheckData data,
        HealthCheckSummary summary
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = securityScanId;
        metric.ScanDate__c = scanDate;
        metric.Section__c = METRIC_SECTION;
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = metricLabel;
        metric.MetricType__c = metricType;
        metric.NumberValue__c = value;
        metric.Severity__c = severity;
        metric.DisplayOrder__c = displayOrder;
        metric.Evidence__c = buildMetricEvidence(metricKey, data, summary);
        metric.Recommendation__c = 'Review Health Check findings manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
        return metric;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        HealthCheckData data,
        List<Integer> capacityCounts
    ) {
        List<Security_Scan_Detail__c> detailRows = new List<Security_Scan_Detail__c>();
        Security_Scan_Detail__c availabilityDetail;

        if (hasAvailabilityIssue(data)) {
            availabilityDetail = buildAvailabilityDetailRow(
                securityScanId,
                scanDate,
                data
            );
            detailRows.add(availabilityDetail);
        }

        List<RiskRecord> safeRisks = data == null ||
            data.risks == null
            ? new List<RiskRecord>()
            : data.risks;
        Integer rowCount = detailRows.size();

        for (RiskRecord risk : safeRisks) {
            if (rowCount >= MAX_DETAIL_ROWS) {
                break;
            }

            Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
            SecurityEvidenceType.setDetailType(detail, null);
            detail.SecurityScan__c = securityScanId;
            detail.DetailKey__c = buildDetailKey(securityScanId, risk);
            detail.Section__c = DETAIL_SECTION;
            Boolean eligible = shouldCreateFinding(risk);
            Boolean informationalReview =
                isNoncompliant(risk) &&
                getCategoryDisplay(risk) == 'Informational';
            detail.MetricKey__c = eligible
                ? RISK_COUNT_METRIC_KEY
                : informationalReview
                      ? INFORMATIONAL_REVIEW_COUNT_METRIC_KEY
                      : EVALUATED_SETTINGS_DETAIL_KEY;
            detail.FindingKey__c = eligible ? buildFindingKey(risk) : null;
            detail.DetailType__c = eligible
                ? 'Health Check Risk'
                : informationalReview
                      ? 'Health Check Informational Review'
                      : 'Health Check Setting Review';
            detail.SourceObjectApiName__c = 'SecurityHealthCheckRisks';
            detail.SourceRecordName__c = getSettingName(risk);
            detail.Status__c = getRiskDisplay(risk);
            detail.ApiType__c = getSettingGroup(risk).left(80);
            detail.Platform__c = ('Current=' + getOrgValue(risk)).left(255);
            detail.RiskLevel__c = eligible ? getSeverity(risk) : 'Info';
            detail.Count__c = 1;
            detail.Evidence__c = buildEvidence(risk);
            detail.Recommendation__c =
                'Recommended Value=' +
                getStandardValue(risk) +
                '. Review this Health Check setting manually in Salesforce Setup.';
            detail.SensitiveDataRedacted__c = true;
            detail.RetainUntil__c = Date.today().addDays(365);

            detailRows.add(detail);
            rowCount++;
        }

        detailRows = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            detailRows
        );
        List<Security_Scan_Detail__c> mandatoryRows = new List<Security_Scan_Detail__c>();
        List<Security_Scan_Detail__c> optionalRows = new List<Security_Scan_Detail__c>();
        for (Integer index = 0; index < detailRows.size(); index++) {
            if (
                availabilityDetail != null &&
                detailRows[index].DetailKey__c ==
                availabilityDetail.DetailKey__c
            ) {
                mandatoryRows.add(detailRows.remove(index));
                break;
            }
        }
        optionalRows.addAll(detailRows);
        Integer optionalCapacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            'health_check',
            3
        );
        Integer retainedOptional = Math.min(
            optionalRows.size(),
            optionalCapacity
        );
        capacityCounts[0] += retainedOptional;
        capacityCounts[1] += optionalRows.size() - retainedOptional;
        detailRows = mandatoryRows;
        for (Integer index = 0; index < retainedOptional; index++) {
            detailRows.add(optionalRows[index]);
        }
        if (!detailRows.isEmpty()) {
            Database.insert(detailRows, AccessLevel.USER_MODE);
        }

        return detailRows.size();
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        HealthCheckData data,
        List<Integer> capacityCounts
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();
        Security_Finding__c availabilityFinding;

        if (hasAvailabilityIssue(data)) {
            availabilityFinding = buildAvailabilityFinding(
                securityScanId,
                scanDate,
                data
            );
            findings.add(availabilityFinding);
        }

        List<RiskRecord> safeRisks = data == null ||
            data.risks == null
            ? new List<RiskRecord>()
            : data.risks;
        Integer findingCount = findings.size();

        for (RiskRecord risk : safeRisks) {
            if (findingCount >= MAX_FINDINGS) {
                break;
            }

            if (!shouldCreateFinding(risk)) {
                continue;
            }

            findings.add(buildFinding(securityScanId, scanDate, risk));
            findingCount++;
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        List<Security_Finding__c> retainedFindings = new List<Security_Finding__c>();
        for (Integer index = 0; index < findings.size(); index++) {
            if (
                availabilityFinding != null &&
                findings[index].FindingKey__c ==
                availabilityFinding.FindingKey__c
            ) {
                retainedFindings.add(findings.remove(index));
                break;
            }
        }
        if (retainedFindings.isEmpty() && !findings.isEmpty()) {
            retainedFindings.add(findings.remove(0));
        }
        Integer optionalCapacity = SecurityScanDmlHeadroomService.getOptionalCapacity(
            'health_check',
            2
        );
        Integer retainedOptional = Math.min(findings.size(), optionalCapacity);
        capacityCounts[0] += retainedOptional;
        capacityCounts[1] += findings.size() - retainedOptional;
        for (Integer index = 0; index < retainedOptional; index++) {
            retainedFindings.add(findings[index]);
        }
        findings = retainedFindings;
        if (!findings.isEmpty()) {
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static Security_Scan_Detail__c buildAvailabilityDetailRow(
        Id securityScanId,
        Date scanDate,
        HealthCheckData data
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildAvailabilityDetailKey(
            securityScanId,
            scanDate,
            data
        );
        detail.Section__c = DETAIL_SECTION;
        detail.MetricKey__c = getAvailabilityMetricKey(data);
        detail.FindingKey__c = buildAvailabilityFindingKey(scanDate, data);
        detail.DetailType__c = 'Health Check Availability';
        detail.SourceObjectApiName__c = getAvailabilitySourceObjectApiName(
            data
        );
        detail.SourceRecordName__c = getAvailabilitySourceRecordName(data);
        detail.Status__c = getAvailabilityStatusLabel(data);
        detail.ApiType__c = 'Tooling API';
        detail.Platform__c = 'Named Credential Security_Observatory_Self';
        detail.RiskLevel__c = getAvailabilitySeverity(data);
        detail.Count__c = 1;
        detail.Evidence__c = buildAvailabilityEvidence(data);
        detail.Recommendation__c = buildAvailabilityRecommendation(data);
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Finding__c buildAvailabilityFinding(
        Id securityScanId,
        Date scanDate,
        HealthCheckData data
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildAvailabilityFindingKey(scanDate, data);
        finding.FindingFingerprint__c = buildAvailabilityFingerprint(data);
        finding.Title__c = buildAvailabilityFindingTitle(data);
        finding.Category__c = FINDING_CATEGORY;
        finding.Severity__c = getAvailabilitySeverity(data);
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(finding.Severity__c);
        finding.Evidence__c = buildAvailabilityEvidence(data);
        finding.Recommendation__c = buildAvailabilityRecommendation(data);
        finding.SourceObjectApiName__c = getAvailabilitySourceObjectApiName(
            data
        );
        finding.SourceRecordName__c = getAvailabilitySourceRecordName(data);
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Finding__c buildFinding(
        Id securityScanId,
        Date scanDate,
        RiskRecord risk
    ) {
        String severity = getSeverity(risk);

        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = buildFindingKey(risk);
        finding.FindingFingerprint__c = buildRiskFingerprint(risk);
        finding.Title__c = ('Health Check risk: ' + getSettingName(risk))
            .left(255);
        finding.Category__c = FINDING_CATEGORY;
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = getRiskScore(severity);
        finding.Evidence__c = buildEvidence(risk);
        finding.Recommendation__c =
            'Review the Health Check setting manually. Recommended Value=' +
            getStandardValue(risk) +
            '. This recommendation is advisory; the Observatory does not change org configuration.';
        finding.SourceObjectApiName__c = 'SecurityHealthCheckRisks';
        finding.SourceRecordName__c = getSettingName(risk);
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

    private static Boolean shouldCreateFinding(RiskRecord risk) {
        String severity = getSeverity(risk);
        return isNoncompliant(risk) &&
            (severity == 'High' ||
            severity == 'Medium' ||
            severity == 'Low');
    }

    private static Boolean isNoncompliant(RiskRecord risk) {
        String status = normalise(risk == null ? null : risk.riskType);
        return status == 'high_risk' || status == 'medium_risk';
    }

    private static Boolean isKnownStatus(RiskRecord risk) {
        return isNoncompliant(risk) ||
            normalise(risk == null ? null : risk.riskType) == 'meets_standard';
    }

    private static String getSeverity(RiskRecord risk) {
        String riskValue = normalise(
            risk == null ? null : risk.settingRiskCategory
        );

        if (riskValue == 'high_risk') {
            return 'High';
        }

        if (riskValue == 'medium_risk') {
            return 'Medium';
        }

        if (riskValue == 'low_risk') {
            return 'Low';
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

        if (severity == 'Low') {
            return 25;
        }

        return 10;
    }

    private static String getScoreSeverity(Decimal score) {
        if (score == null) {
            return 'Info';
        }

        if (score < 70) {
            return 'High';
        }

        if (score < 90) {
            return 'Medium';
        }

        return 'None';
    }

    private static String buildEvidence(RiskRecord risk) {
        return ('Setting=' +
            getSettingName(risk) +
            '; Group=' +
            getSettingGroup(risk) +
            '; Current Value=' +
            getOrgValue(risk) +
            '; Recommended Value=' +
            getStandardValue(risk) +
            '; Status=' +
            getRiskDisplay(risk) +
            '; Category=' +
            getCategoryDisplay(risk) +
            '. Values are sanitised and raw headers, tokens, session identifiers and authentication values are not stored.')
            .left(30000);
    }

    private static String getSettingName(RiskRecord risk) {
        return firstNonBlank(
                risk == null ? null : risk.setting,
                null,
                null,
                'Unknown Health Check setting'
            )
            .left(255);
    }

    private static String getSettingGroup(RiskRecord risk) {
        return firstNonBlank(
                risk == null ? null : risk.settingGroup,
                null,
                null,
                'Uncategorised'
            )
            .left(255);
    }

    private static String getOrgValue(RiskRecord risk) {
        return firstNonBlank(
                risk == null ? null : risk.orgValue,
                null,
                null,
                'Not captured'
            )
            .left(255);
    }

    private static String getStandardValue(RiskRecord risk) {
        return firstNonBlank(
                risk == null ? null : risk.standardValue,
                null,
                null,
                'Not captured'
            )
            .left(255);
    }

    private static String getRiskDisplay(RiskRecord risk) {
        String status = normalise(risk == null ? null : risk.riskType);
        if (status == 'high_risk') {
            return 'Critical';
        }
        if (status == 'medium_risk') {
            return 'Warning';
        }
        if (status == 'meets_standard') {
            return 'Compliant';
        }
        return 'Unknown';
    }

    private static String getCategoryDisplay(RiskRecord risk) {
        String category = normalise(
            risk == null ? null : risk.settingRiskCategory
        );
        if (category == 'high_risk') {
            return 'High';
        }
        if (category == 'medium_risk') {
            return 'Medium';
        }
        if (category == 'low_risk') {
            return 'Low';
        }
        if (category == 'informational') {
            return 'Informational';
        }
        return 'Unknown';
    }

    private static String buildFindingKey(RiskRecord risk) {
        return RISK_FINDING_RULE_KEY +
            ':' +
            buildRiskFingerprint(risk).left(24);
    }

    private static Boolean hasCollectedRisks(HealthCheckData data) {
        return data != null &&
            data.risksCollected == true &&
            data.risks != null;
    }

    private static Boolean hasAvailabilityIssue(HealthCheckData data) {
        return data == null ||
            data.score == null ||
            !hasCollectedRisks(data) ||
            data.limitedRiskEvidence == true;
    }

    private static String getAvailabilityMetricKey(HealthCheckData data) {
        if (data == null || data.score == null) {
            return SCORE_METRIC_KEY;
        }

        return RISK_COUNT_METRIC_KEY;
    }

    private static String getAvailabilitySourceObjectApiName(
        HealthCheckData data
    ) {
        if (data == null || data.score == null) {
            return 'SecurityHealthCheck';
        }

        return 'SecurityHealthCheckRisks';
    }

    private static String getAvailabilitySourceRecordName(
        HealthCheckData data
    ) {
        if (data == null || data.score == null) {
            return 'Health Check score';
        }

        return 'Health Check risks';
    }

    private static String getAvailabilitySeverity(HealthCheckData data) {
        String classification = getAvailabilityClassification(data);

        if (
            classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING ||
            classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED ||
            classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS
        ) {
            return 'Medium';
        }

        return data != null && data.hadError ? 'Medium' : 'Low';
    }

    private static String buildAvailabilityEvidence(HealthCheckData data) {
        List<String> evidenceParts = new List<String>{
            'Health Check visibility requires review. Data is collected read-only through Tooling API using Named Credential Security_Observatory_Self.'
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

        if (data == null || data.score == null) {
            evidenceParts.add(
                'Health Check score was unavailable, so the scanner did not store a misleading healthcheck.score metric value.'
            );
        }

        if (!hasCollectedRisks(data)) {
            evidenceParts.add(
                'Health Check risk rows were unavailable, so the scanner did not store misleading risk count metrics.'
            );
        }

        if (data != null && !String.isBlank(data.scoreIssueMessage)) {
            evidenceParts.add(
                'Score collection issue=' +
                    sanitiseText(data.scoreIssueMessage).left(1000) +
                    '.'
            );
        }

        if (data != null && !String.isBlank(data.riskIssueMessage)) {
            evidenceParts.add(
                (data.limitedRiskEvidence == true
                        ? 'Source classification issue='
                        : 'Risk collection issue=') +
                    sanitiseText(data.riskIssueMessage).left(1000) +
                    '.'
            );
        }

        if (data != null && !String.isBlank(data.errorMessage)) {
            evidenceParts.add(
                'Tooling API collection issue=' +
                    sanitiseText(data.errorMessage).left(1000) +
                    '.'
            );
        }

        evidenceParts.add(
            'Secrets, tokens, session identifiers, raw headers and authentication values are not stored.'
        );
        return String.join(evidenceParts, ' ').left(30000);
    }

    private static String buildAvailabilityFindingKey(
        Date scanDate,
        HealthCheckData data
    ) {
        return AVAILABILITY_FINDING_RULE_KEY +
            ':' +
            buildAvailabilityFingerprint(data).left(24);
    }

    private static String buildAvailabilityDetailKey(
        Id securityScanId,
        Date scanDate,
        HealthCheckData data
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            String.valueOf(scanDate) +
            '|' +
            getAvailabilityMetricKey(data) +
            '|' +
            buildAvailabilityFingerprint(data);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            getAvailabilityMetricKey(data) +
            ':' +
            digest.left(24);
    }

    private static String buildAvailabilityFingerprint(HealthCheckData data) {
        String source =
            getAvailabilityMetricKey(data) +
            '|' +
            getAvailabilityClassification(data) +
            '|' +
            String.valueOf(
                data == null ? null : data.availabilityHttpStatusCode
            ) +
            '|' +
            String.valueOf(data == null || data.score == null) +
            '|' +
            String.valueOf(data == null ? null : data.risksCollected) +
            '|' +
            sanitiseText(data == null ? null : data.scoreIssueMessage) +
            '|' +
            sanitiseText(data == null ? null : data.riskIssueMessage) +
            '|' +
            sanitiseText(data == null ? null : data.errorMessage);
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildDetailKey(Id securityScanId, RiskRecord risk) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            buildRiskFingerprint(risk);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            RISK_COUNT_METRIC_KEY +
            ':' +
            digest.left(24);
    }

    private static String buildRiskFingerprint(RiskRecord risk) {
        String source =
            getSettingName(risk) +
            '|' +
            getSettingGroup(risk) +
            '|' +
            firstNonBlank(
                    risk == null ? null : risk.settingRiskCategory,
                    risk == null ? null : risk.riskType,
                    null,
                    'Risk not captured'
                )
                .left(255) +
            '|' +
            getOrgValue(risk) +
            '|' +
            getStandardValue(risk);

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

    private static Decimal readDecimal(
        Map<String, Object> row,
        String fieldName
    ) {
        Object value = row == null ? null : row.get(fieldName);

        if (value == null) {
            return null;
        }

        if (value instanceof Decimal) {
            return (Decimal) value;
        }

        String textValue = String.valueOf(value).trim();

        if (String.isBlank(textValue)) {
            return null;
        }

        if (textValue.endsWith('%')) {
            textValue = textValue.left(textValue.length() - 1).trim();
        }

        textValue = textValue.replace(',', '');

        try {
            return Decimal.valueOf(textValue);
        } catch (Exception ex) {
            throw new ToolingApiException(
                'Unable to parse decimal field ' + fieldName + '.'
            );
        }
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

    private static String buildMetricEvidence(
        String metricKey,
        HealthCheckData data,
        HealthCheckSummary summary
    ) {
        String evidence = 'Health Check metric generated through Tooling API using Named Credential Security_Observatory_Self. Secrets, tokens, session identifiers, raw headers and authentication values are not stored.';

        if (metricKey == SCORE_METRIC_KEY) {
            evidence +=
                ' ' +
                BASELINE_CONTEXT_PREFIX +
                (data == null || String.isBlank(data.baselineContext)
                    ? 'UNKNOWN'
                    : data.baselineContext) +
                '. Baseline context is captured at scan time.';
        } else {
            evidence +=
                ' ' +
                COUNT_SEMANTICS_MARKER +
                '. Evaluated settings=' +
                summary.evaluatedCount +
                '; Non-compliant settings=' +
                summary.noncompliantCount +
                '; Finding-eligible settings=' +
                summary.riskCount +
                '; Informational review settings=' +
                summary.informationalReviewCount +
                '; Unknown-category settings=' +
                summary.unknownCategoryCount +
                '; Unknown-status settings=' +
                summary.unknownStatusCount +
                '.';
        }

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

    private static String formatMetricValueForLog(Object value) {
        return value == null ? 'Unavailable' : String.valueOf(value);
    }

    private static Boolean isPendingDmlCalloutError(Exception ex) {
        String message = normalise(ex == null ? null : ex.getMessage());
        return message.contains('uncommitted work pending') ||
            message.contains('commit or rollback before calling out');
    }

    private static void captureAvailabilityOutcome(
        HealthCheckData data,
        Exception ex
    ) {
        if (data == null || ex == null) {
            return;
        }

        String classification = getAvailabilityClassificationFromException(ex);

        if (
            String.isBlank(data.availabilityClassification) &&
            !String.isBlank(classification)
        ) {
            data.availabilityClassification = classification;
        }

        Integer httpStatusCode = getHttpStatusCode(ex);
        if (data.availabilityHttpStatusCode == null && httpStatusCode != null) {
            data.availabilityHttpStatusCode = httpStatusCode;
        }
    }

    private static String getAvailabilityClassification(HealthCheckData data) {
        if (
            data != null &&
            data.limitedRiskEvidence == true &&
            data.score != null &&
            hasCollectedRisks(data) &&
            String.isBlank(data.availabilityClassification)
        ) {
            return CLASSIFICATION_SOURCE_LIMITED;
        }
        return String.isBlank(
                data == null ? null : data.availabilityClassification
            )
            ? CLASSIFICATION_UNAVAILABLE
            : data.availabilityClassification;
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

        return httpStatusCode == null ? null : CLASSIFICATION_UNAVAILABLE;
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

    private static String buildAvailabilityFindingTitle(HealthCheckData data) {
        String classification = getAvailabilityClassification(data);

        if (classification == CLASSIFICATION_SOURCE_LIMITED) {
            return 'Health Check source classification requires review';
        }

        if (classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING) {
            return 'Health Check self-callout setup is incomplete';
        }

        if (classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED) {
            return 'Health Check self-callout requires principal re-authentication';
        }

        if (classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS) {
            return 'Health Check self-callout access requires review';
        }

        return 'Health Check data availability requires review';
    }

    private static String getAvailabilityStatusLabel(HealthCheckData data) {
        String classification = getAvailabilityClassification(data);

        if (classification == CLASSIFICATION_SOURCE_LIMITED) {
            return 'Limited evidence';
        }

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

    private static String buildAvailabilityRecommendation(
        HealthCheckData data
    ) {
        String classification = getAvailabilityClassification(data);

        if (classification == CLASSIFICATION_SOURCE_LIMITED) {
            return 'Review unclassified Health Check settings manually in Salesforce Setup. Counts exclude rows whose source status or category cannot establish finding eligibility. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING) {
            return 'Configure Security_Observatory_Self Named Credential and External Credential principal access, then rerun Health Check. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED) {
            return 'Review the Security_Observatory_Self External Credential principal authentication, then rerun Health Check if appropriate. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS) {
            return 'Review Security_Observatory_Self access and the External Credential principal permissions before rerunning Health Check. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        return 'Review Named Credential Security_Observatory_Self access and Health Check availability manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
    }

    private static String sanitiseText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String output = value.trim();
        output = output.replaceAll(
            '(?i)authorization\\s*[:=]\\s*bearer\\s+[^\\s,;]+',
            '[REDACTED AUTHORIZATION HEADER]'
        );
        output = output.replaceAll(
            '(?i)auth[_-]?header\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED AUTH HEADER]'
        );
        output = output.replaceAll(
            '(?i)access[_-]?token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED TOKEN]'
        );
        output = output.replaceAll(
            '(?i)refresh[_-]?token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED REFRESH CREDENTIAL]'
        );
        output = output.replaceAll(
            '(?i)session[_-]?id\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED SESSION IDENTIFIER]'
        );
        output = output.replaceAll(
            '(?i)client[_-]?secret\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED SECRET]'
        );
        output = output.replaceAll(
            '(?i)certificate[_-]?body\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED CERTIFICATE BODY]'
        );
        output = output.replaceAll(
            '(?i)private[_-]?key\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED PRIVATE KEY]'
        );
        output = output.replaceAll(
            '(?i)password\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED PASSWORD]'
        );
        output = output.replaceAll(
            '(?i)secret\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED SECRET]'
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

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
