public inherited sharing class SetupAuditTrailScanner {
    private static final String SECTION = 'Overview';
    private static final String CHANGES_7_METRIC_KEY = 'setup_audit.changes_7_days_count';
    private static final String CHANGES_30_METRIC_KEY = 'setup_audit.changes_30_days_count';
    private static final String CHANGES_90_METRIC_KEY = 'setup_audit.changes_90_days_count';
    private static final String SENSITIVE_7_METRIC_KEY = 'setup_audit.sensitive_changes_7_days_count';
    private static final String SENSITIVE_30_METRIC_KEY = 'setup_audit.sensitive_changes_30_days_count';
    private static final String SENSITIVE_90_METRIC_KEY = 'setup_audit.sensitive_changes_90_days_count';
    private static final String ADMIN_CHANGES_METRIC_KEY = 'setup_audit.admin_or_delegated_admin_changes_count';
    private static final String COVERAGE_CHECK_METRIC_KEY = 'setup_audit.coverage_check';
    private static final String SENSITIVE_RULE_KEY = 'setup_audit.sensitive_changes_7_days';
    private static final String ADMIN_RULE_KEY = 'setup_audit.admin_or_delegated_admin_changes';
    private static final String SECURITY_CRITICAL_RULE_KEY = 'setup_audit.security_critical_changes';
    private static final String COVERAGE_RULE_KEY = 'setup_audit.visibility_limited';
    private static final String COVERAGE_STATUS_AVAILABLE = 'Available';
    private static final String COVERAGE_STATUS_PARTIAL = 'Partial';
    private static final String COVERAGE_STATUS_UNAVAILABLE = 'Unavailable';
    private static final Integer MAX_AUDIT_RECORDS = 1000;
    private static final Integer MAX_AUDIT_QUERY_RECORDS = 1001;
    private static final Integer MAX_DETAIL_ROWS = 1000;

    private static Boolean sourceTruncatedForCurrentScan = false;

    @TestVisible
    private static List<AuditRecord> testAuditRecords;
    @TestVisible
    private static AuditCollectionResult testCollectionResult;
    @TestVisible
    private static Boolean testSourceCountFailure;

    public class SetupAuditTrailScannerException extends Exception {
    }

    public class AuditRecord {
        public String auditId;
        public Datetime createdDate;
        public String action;
        public String displayText;
        public String section;
        public Id createdById;
        public String createdByName;
        public String createdByUsername;
    }

    public class AuditCollectionResult {
        public List<AuditRecord> records = new List<AuditRecord>();
        public String coverageStatus = COVERAGE_STATUS_AVAILABLE;
        public List<String> coverageNotes = new List<String>();
        public Boolean capacityTruncated = false;
    }

    private class AuditSummary {
        public Integer changes7Days = 0;
        public Integer changes30Days = 0;
        public Integer changes90Days = 0;
        public Integer sensitive7Days = 0;
        public Integer sensitive30Days = 0;
        public Integer sensitive90Days = 0;
        public Integer adminOrDelegatedChanges = 0;
        public Integer securityCriticalChanges = 0;
    }

    public static void scan(Id securityScanId) {
        sourceTruncatedForCurrentScan = false;
        if (securityScanId == null) {
            throw new SetupAuditTrailScannerException(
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
        AuditCollectionResult collectionResult = getAuditCollectionResult();
        AuditSummary summary = buildSummary(collectionResult.records);
        Integer metricsInserted = shouldPersistCountMetrics(collectionResult)
            ? insertMetrics(
                  securityScanId,
                  scanDate,
                  summary,
                  collectionResult.capacityTruncated == true
              )
            : 0;
        Integer detailRowsInserted = insertDetailRows(
            securityScanId,
            scanDate,
            collectionResult
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            summary,
            collectionResult,
            collectionResult.capacityTruncated == true
        );

        SecurityObservatoryLogger.info(
            'SetupAuditTrailScanner',
            securityScanId,
            scanRecord.CorrelationId__c,
            'Setup Audit Trail scanner completed. CoverageStatus=' +
                collectionResult.coverageStatus +
                '; Records=' +
                collectionResult.records.size() +
                '; MetricsInserted=' +
                metricsInserted +
                '; DetailRowsInserted=' +
                detailRowsInserted +
                '; FindingsInserted=' +
                findingsInserted
        );
    }

    public static String getSourceEvidenceReasonForCurrentScan() {
        return sourceTruncatedForCurrentScan ? 'capacity_truncated' : null;
    }

    private static AuditCollectionResult getAuditCollectionResult() {
        if (Test.isRunningTest() && testCollectionResult != null) {
            return applyCapacityLimit(
                normaliseCollectionResult(testCollectionResult),
                System.now().addDays(-90)
            );
        }

        if (Test.isRunningTest() && testAuditRecords != null) {
            AuditCollectionResult testResult = new AuditCollectionResult();
            testResult.records = testAuditRecords;
            return applyCapacityLimit(testResult, System.now().addDays(-90));
        }

        AuditCollectionResult result = new AuditCollectionResult();
        Map<String, Schema.SObjectField> fieldMap = getFieldMap(
            'SetupAuditTrail'
        );

        if (fieldMap.isEmpty()) {
            result.coverageStatus = COVERAGE_STATUS_UNAVAILABLE;
            result.coverageNotes.add(
                'Setup Audit Trail was not exposed to this runtime context.'
            );
            return result;
        }

        if (!fieldMap.containsKey('CreatedDate')) {
            result.coverageStatus = COVERAGE_STATUS_UNAVAILABLE;
            result.coverageNotes.add(
                'Setup Audit Trail date fields were not exposed to this runtime context.'
            );
            return result;
        }

        List<String> selectedFields = new List<String>{ 'Id', 'CreatedDate' };
        List<String> missingFields = new List<String>();
        addFieldIfAvailable(selectedFields, fieldMap, 'Action', missingFields);
        addFieldIfAvailable(selectedFields, fieldMap, 'Display', missingFields);
        addFieldIfAvailable(selectedFields, fieldMap, 'Section', missingFields);
        addFieldIfAvailable(
            selectedFields,
            fieldMap,
            'CreatedById',
            missingFields
        );

        if (!missingFields.isEmpty()) {
            result.coverageStatus = COVERAGE_STATUS_PARTIAL;
            result.coverageNotes.add(
                'Optional fields were not fully exposed: ' +
                    String.join(missingFields, ', ') +
                    '.'
            );
        }

        Datetime cutoff = System.now().addDays(-90);
        String queryText = buildAuditQuery(selectedFields);

        List<SObject> rows;

        try {
            rows = Database.queryWithBinds(
                queryText,
                new Map<String, Object>{ 'cutoff' => cutoff },
                AccessLevel.USER_MODE
            );
        } catch (Exception ex) {
            result.coverageStatus = COVERAGE_STATUS_UNAVAILABLE;
            result.coverageNotes = new List<String>{
                'Setup Audit Trail query could not be completed under current runtime access.'
            };
            return result;
        }

        if (rows.size() > MAX_AUDIT_RECORDS) {
            result = markCapacityTruncated(result, cutoff);
            while (rows.size() > MAX_AUDIT_RECORDS) {
                rows.remove(rows.size() - 1);
            }
        }

        Set<Id> createdByIds = new Set<Id>();

        for (SObject row : rows) {
            Id createdById = readId(row, 'CreatedById');

            if (createdById != null) {
                createdByIds.add(createdById);
            }
        }

        Map<Id, User> usersById = new Map<Id, User>();

        if (!createdByIds.isEmpty()) {
            try {
                usersById = new Map<Id, User>(
                    [
                        SELECT Id, Name, Username
                        FROM User
                        WHERE Id IN :createdByIds
                        WITH USER_MODE
                        LIMIT 5000
                    ]
                );
            } catch (Exception ex) {
                if (result.coverageStatus == COVERAGE_STATUS_AVAILABLE) {
                    result.coverageStatus = COVERAGE_STATUS_PARTIAL;
                }

                result.coverageNotes.add(
                    'Responsible user context was not fully exposed to this runtime context.'
                );
            }
        }

        for (SObject row : rows) {
            AuditRecord record = new AuditRecord();
            record.auditId = readString(row, 'Id');
            record.createdDate = readDatetime(row, 'CreatedDate');
            record.action = sanitiseText(readString(row, 'Action'));
            record.displayText = sanitiseText(readString(row, 'Display'));
            record.section = sanitiseText(readString(row, 'Section'));
            record.createdById = readId(row, 'CreatedById');

            User responsibleUser = usersById.get(record.createdById);

            if (responsibleUser != null) {
                record.createdByName = responsibleUser.Name;
                record.createdByUsername = responsibleUser.Username;
            }

            result.records.add(record);
        }

        return normaliseCollectionResult(result);
    }

    @TestVisible
    private static String buildAuditQuery(List<String> selectedFields) {
        return 'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM SetupAuditTrail WHERE CreatedDate >= :cutoff' +
            ' ORDER BY CreatedDate DESC, Id ASC LIMIT ' +
            MAX_AUDIT_QUERY_RECORDS;
    }

    private static AuditCollectionResult applyCapacityLimit(
        AuditCollectionResult collectionResult,
        Datetime cutoff
    ) {
        AuditCollectionResult result = normaliseCollectionResult(
            collectionResult
        );
        if (
            result.capacityTruncated == true ||
            result.records.size() > MAX_AUDIT_RECORDS
        ) {
            result = markCapacityTruncated(result, cutoff);
            while (result.records.size() > MAX_AUDIT_RECORDS) {
                result.records.remove(result.records.size() - 1);
            }
        }
        return result;
    }

    private static AuditCollectionResult markCapacityTruncated(
        AuditCollectionResult collectionResult,
        Datetime cutoff
    ) {
        AuditCollectionResult result = normaliseCollectionResult(
            collectionResult
        );
        result.capacityTruncated = true;
        sourceTruncatedForCurrentScan = true;
        if (result.coverageStatus != COVERAGE_STATUS_UNAVAILABLE) {
            result.coverageStatus = COVERAGE_STATUS_PARTIAL;
        }
        for (
            Integer noteIndex = result.coverageNotes.size() - 1;
            noteIndex >= 0;
            noteIndex--
        ) {
            if (
                result.coverageNotes[noteIndex] ==
                'Setup Audit Trail coverage was collected normally.'
            ) {
                result.coverageNotes.remove(noteIndex);
            }
        }
        String lowerBoundNote =
            'The 90-day source returned more than 1,000 rows. The newest 1,000 were evaluated; all persisted counts are lower bounds and zero does not establish absence.';
        if (!result.coverageNotes.contains(lowerBoundNote)) {
            result.coverageNotes.add(lowerBoundNote);
        }

        try {
            Integer sourceRowCount = querySourceRowCount(cutoff);
            if (
                sourceRowCount != null &&
                sourceRowCount >= MAX_AUDIT_QUERY_RECORDS
            ) {
                result.coverageNotes.add(
                    'Optional source population count=' +
                        String.valueOf(sourceRowCount) + '.'
                );
            } else if (sourceRowCount != null) {
                result.coverageNotes.add(
                    'Optional source population count did not confirm overflow; the 1,001-row query result remains the basis for lower-bound reporting.'
                );
            }
        } catch (Exception ignoredCountException) {
            result.coverageNotes.add(
                'Optional USER_MODE source population count was unavailable; the 1,001-row query result still establishes overflow.'
            );
        }
        return result;
    }

    private static Integer querySourceRowCount(Datetime cutoff) {
        if (Test.isRunningTest()) {
            if (testSourceCountFailure == true) {
                throw new SetupAuditTrailScannerException(
                    'Optional source count query failed.'
                );
            }
            return null;
        }
        return Database.countQueryWithBinds(
            'SELECT COUNT() FROM SetupAuditTrail WHERE CreatedDate >= :cutoff',
            new Map<String, Object>{ 'cutoff' => cutoff },
            AccessLevel.USER_MODE
        );
    }

    private static AuditSummary buildSummary(List<AuditRecord> records) {
        AuditSummary summary = new AuditSummary();

        for (AuditRecord record : records) {
            if (isWithinDays(record, 90)) {
                summary.changes90Days++;

                if (isSensitiveChange(record)) {
                    summary.sensitive90Days++;
                }
            }

            if (isWithinDays(record, 30)) {
                summary.changes30Days++;

                if (isSensitiveChange(record)) {
                    summary.sensitive30Days++;
                }
            }

            if (isWithinDays(record, 7)) {
                summary.changes7Days++;

                if (isSensitiveChange(record)) {
                    summary.sensitive7Days++;
                }
            }

            if (isAdminOrDelegatedAdminChange(record)) {
                summary.adminOrDelegatedChanges++;
            }

            if (isSecurityCriticalChange(record)) {
                summary.securityCriticalChanges++;
            }
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        AuditSummary summary,
        Boolean capacityTruncated
    ) {
        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                CHANGES_7_METRIC_KEY,
                'Setup Changes in Last 7 Days',
                summary.changes7Days,
                getInfoSeverity(summary.changes7Days),
                120
            ),
            buildMetric(
                securityScanId,
                scanDate,
                CHANGES_30_METRIC_KEY,
                'Setup Changes in Last 30 Days',
                summary.changes30Days,
                getInfoSeverity(summary.changes30Days),
                121
            ),
            buildMetric(
                securityScanId,
                scanDate,
                CHANGES_90_METRIC_KEY,
                'Setup Changes in Last 90 Days',
                summary.changes90Days,
                getInfoSeverity(summary.changes90Days),
                122
            ),
            buildMetric(
                securityScanId,
                scanDate,
                SENSITIVE_7_METRIC_KEY,
                'Sensitive Setup Changes in Last 7 Days',
                summary.sensitive7Days,
                summary.sensitive7Days > 0 ? 'Medium' : 'None',
                123
            ),
            buildMetric(
                securityScanId,
                scanDate,
                SENSITIVE_30_METRIC_KEY,
                'Sensitive Setup Changes in Last 30 Days',
                summary.sensitive30Days,
                summary.sensitive30Days > 0 ? 'Medium' : 'None',
                124
            ),
            buildMetric(
                securityScanId,
                scanDate,
                SENSITIVE_90_METRIC_KEY,
                'Sensitive Setup Changes in Last 90 Days',
                summary.sensitive90Days,
                summary.sensitive90Days > 0 ? 'Medium' : 'None',
                125
            ),
            buildMetric(
                securityScanId,
                scanDate,
                ADMIN_CHANGES_METRIC_KEY,
                'Admin or Delegated Admin Setup Changes',
                summary.adminOrDelegatedChanges,
                summary.adminOrDelegatedChanges > 0 ? 'Medium' : 'None',
                126
            )
        };

        if (capacityTruncated == true) {
            for (Security_Metric__c metric : metrics) {
                metric.Evidence__c =
                    metric.Evidence__c +
                    ' The stored NumberValue is an observed lower bound: the 90-day Setup Audit Trail source exceeded 1,000 rows and only the newest 1,000 were evaluated. A zero value does not establish absence.';
            }
        }

        Database.insert(metrics, AccessLevel.USER_MODE);
        return metrics.size();
    }

    private static Security_Metric__c buildMetric(
        Id securityScanId,
        Date scanDate,
        String metricKey,
        String label,
        Integer value,
        String severity,
        Integer displayOrder
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = securityScanId;
        metric.ScanDate__c = scanDate;
        metric.Section__c = SECTION;
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = label;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = value;
        metric.Severity__c = severity;
        metric.DisplayOrder__c = displayOrder;
        metric.Evidence__c = 'Setup Audit Trail inventory generated from recent setup activity. Sensitive values, raw IP addresses, session identifiers, tokens and secrets are not stored.';
        metric.Recommendation__c = 'Review recent Setup changes manually and confirm they match approved change requests.';
        return metric;
    }

    private static Integer insertDetailRows(
        Id securityScanId,
        Date scanDate,
        AuditCollectionResult collectionResult
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        Boolean reserveCoverageDetail = collectionResult != null &&
            collectionResult.capacityTruncated == true;
        Integer maxObservedDetailRows = MAX_DETAIL_ROWS -
            (reserveCoverageDetail ? 1 : 0);
        List<AuditRecord> records = collectionResult == null ||
            collectionResult.records == null
            ? new List<AuditRecord>()
            : collectionResult.records;

        for (AuditRecord record : records) {
            if (details.size() >= maxObservedDetailRows) {
                break;
            }

            if (isWithinDays(record, 7)) {
                addDetail(
                    details,
                    securityScanId,
                    record,
                    CHANGES_7_METRIC_KEY,
                    'Setup Change',
                    null,
                    maxObservedDetailRows
                );
            }

            if (isWithinDays(record, 30)) {
                addDetail(
                    details,
                    securityScanId,
                    record,
                    CHANGES_30_METRIC_KEY,
                    'Setup Change',
                    null,
                    maxObservedDetailRows
                );
            }

            if (isWithinDays(record, 90)) {
                addDetail(
                    details,
                    securityScanId,
                    record,
                    CHANGES_90_METRIC_KEY,
                    'Setup Change',
                    null,
                    maxObservedDetailRows
                );
            }

            if (isSensitiveChange(record)) {
                if (isWithinDays(record, 7)) {
                    addDetail(
                        details,
                        securityScanId,
                        record,
                        SENSITIVE_7_METRIC_KEY,
                        'Sensitive Setup Change',
                        buildFindingKey(SENSITIVE_RULE_KEY, scanDate),
                        maxObservedDetailRows
                    );
                }

                if (isWithinDays(record, 30)) {
                    addDetail(
                        details,
                        securityScanId,
                        record,
                        SENSITIVE_30_METRIC_KEY,
                        'Sensitive Setup Change',
                        null,
                        maxObservedDetailRows
                    );
                }

                if (isWithinDays(record, 90)) {
                    addDetail(
                        details,
                        securityScanId,
                        record,
                        SENSITIVE_90_METRIC_KEY,
                        'Sensitive Setup Change',
                        null,
                        maxObservedDetailRows
                    );
                }
            }

            if (isAdminOrDelegatedAdminChange(record)) {
                addDetail(
                    details,
                    securityScanId,
                    record,
                    ADMIN_CHANGES_METRIC_KEY,
                    'Admin Setup Change',
                    buildFindingKey(ADMIN_RULE_KEY, scanDate),
                    maxObservedDetailRows
                );
            }
        }

        addCoverageDetailIfNeeded(
            details,
            securityScanId,
            scanDate,
            collectionResult
        );

        if (!details.isEmpty()) {
            sanitiseDetailRows(details);
            if (reserveCoverageDetail) {
                List<Security_Scan_Detail__c> reservedCoverageDetails = new List<Security_Scan_Detail__c>();
                for (Integer index = details.size() - 1; index >= 0; index--) {
                    if (details[index].MetricKey__c == COVERAGE_CHECK_METRIC_KEY) {
                        reservedCoverageDetails.add(details[index]);
                        details.remove(index);
                    }
                }
                Integer retainedRowLimit = SecurityObservatoryExposurePolicy.getRetainedRowLimit(
                    details.size() + reservedCoverageDetails.size()
                );
                Integer observedRowLimit = Math.max(
                    0,
                    retainedRowLimit - reservedCoverageDetails.size()
                );
                details = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                    details,
                    observedRowLimit
                );
                details.addAll(reservedCoverageDetails);
            } else {
                details = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                    details
                );
            }
            Integer failedRows = insertDetailRowsSafely(
                securityScanId,
                details
            );

            if (failedRows > 0) {
                SecurityObservatoryLogger.warning(
                    'SetupAuditTrailScanner',
                    securityScanId,
                    null,
                    'Setup Audit Trail detail rows had insert failures after sanitisation. FailedRows=' +
                    String.valueOf(failedRows)
                );
            }
        }

        return details.size();
    }

    private static void addDetail(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        AuditRecord record,
        String metricKey,
        String detailType,
        String findingKey,
        Integer maximumRows
    ) {
        if (details.size() >= maximumRows) {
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
        detail.SubjectName__c = getResponsibleDisplayName(record);
        detail.SubjectUsername__c = getResponsibleUsername(record);
        detail.SourceObjectApiName__c = 'SetupAuditTrail';
        detail.SourceRecordName__c = getActionDisplay(record);
        detail.Status__c = getRiskStatus(record);
        detail.LastObservedAt__c = record.createdDate;
        detail.Application__c = buildRiskReason(record);
        detail.Platform__c = getSectionDisplay(record);
        detail.LoginType__c = getActionDisplay(record);
        detail.ApiType__c = 'Setup Audit Trail';
        detail.RiskLevel__c = getRiskLevel(record);
        detail.Evidence__c = buildEvidence(record);
        detail.Recommendation__c = getRecommendation(record);
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        details.add(detail);
    }

    private static void sanitiseDetailRows(
        List<Security_Scan_Detail__c> details
    ) {
        for (Security_Scan_Detail__c detail : details) {
            detail.ApiType__c = safeDetailText(detail.ApiType__c, 80);
            detail.LoginType__c = safeDetailText(detail.LoginType__c, 80);
            detail.Platform__c = safeDetailText(detail.Platform__c, 80);
            detail.RiskLevel__c = safeDetailText(detail.RiskLevel__c, 40);
            detail.SubjectName__c = safeDetailText(detail.SubjectName__c, 255);
            detail.SubjectUsername__c = safeDetailText(
                detail.SubjectUsername__c,
                255
            );
            detail.ProfileName__c = safeDetailText(detail.ProfileName__c, 255);
            detail.SourceRecordName__c = safeDetailText(
                detail.SourceRecordName__c,
                255
            );
            detail.Recommendation__c = safeDetailText(
                detail.Recommendation__c,
                255
            );
            detail.Evidence__c = safeDetailText(detail.Evidence__c, 32000);
        }
    }

    private static Integer insertDetailRowsSafely(
        Id securityScanId,
        List<Security_Scan_Detail__c> details
    ) {
        Database.SaveResult[] saveResults = Database.insert(
            details,
            false,
            AccessLevel.USER_MODE
        );
        Integer failedRows = 0;

        for (Database.SaveResult saveResult : saveResults) {
            if (!saveResult.isSuccess()) {
                failedRows++;
            }
        }

        return failedRows;
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        AuditSummary summary,
        AuditCollectionResult collectionResult,
        Boolean capacityTruncated
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        if (summary.sensitive7Days > 0) {
            findings.add(
                buildFinding(
                    securityScanId,
                    scanDate,
                    SENSITIVE_RULE_KEY,
                    'Sensitive Setup changes detected in the last 7 days',
                    'Medium',
                    50,
                    'Sensitive Setup changes were observed in the last 7 days. Count=' +
                        summary.sensitive7Days +
                        '.' +
                        getLowerBoundEvidenceSuffix(capacityTruncated),
                    'Review this Setup change and confirm it matches an approved change request.'
                )
            );
        }

        if (summary.adminOrDelegatedChanges > 0) {
            findings.add(
                buildFinding(
                    securityScanId,
                    scanDate,
                    ADMIN_RULE_KEY,
                    'Admin or delegated admin Setup changes require review',
                    'Medium',
                    50,
                    'Admin or delegated-admin-related Setup changes were observed. Count=' +
                        summary.adminOrDelegatedChanges +
                        '.' +
                        getLowerBoundEvidenceSuffix(capacityTruncated),
                    'Review this Setup change and confirm it matches an approved change request.'
                )
            );
        }

        if (summary.securityCriticalChanges > 0) {
            findings.add(
                buildFinding(
                    securityScanId,
                    scanDate,
                    SECURITY_CRITICAL_RULE_KEY,
                    'Security-critical Setup changes require review',
                    'High',
                    80,
                    'Permission, profile, login, session, security or credential related Setup changes were observed. Count=' +
                        summary.securityCriticalChanges +
                        '.' +
                        getLowerBoundEvidenceSuffix(capacityTruncated),
                    'Review whether this permission/security configuration change was expected.'
                )
            );
        }

        if (hasLimitedCoverage(collectionResult)) {
            findings.add(
                buildCoverageFinding(securityScanId, scanDate, collectionResult)
            );
        }

        if (!findings.isEmpty()) {
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static Security_Finding__c buildCoverageFinding(
        Id securityScanId,
        Date scanDate,
        AuditCollectionResult collectionResult
    ) {
        String coverageStatus = getCoverageStatus(collectionResult);
        String title = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'Setup Audit Trail coverage is unavailable'
            : 'Setup Audit Trail coverage is partial';
        String severity = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'High'
            : 'Medium';
        Integer riskScore = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 70
            : 45;
        String evidence =
            'Setup Audit Trail coverage was ' +
            coverageStatus.toLowerCase() +
            '. CoverageStatus=' +
            coverageStatus +
            '. Reason=' +
            buildCoverageReason(collectionResult) +
            (coverageStatus == COVERAGE_STATUS_UNAVAILABLE
                ? ' Count metrics were not persisted so the scan does not imply a clean result.'
                : ' Available records were processed, but the source coverage was incomplete.') +
            ' No secrets, tokens, session identifiers, raw IP addresses or raw sensitive Setup values are stored.';

        Security_Finding__c finding = buildFinding(
            securityScanId,
            scanDate,
            COVERAGE_RULE_KEY,
            title,
            severity,
            riskScore,
            evidence,
            'Review Setup Audit Trail visibility and treat this scan as incomplete until source coverage is restored.'
        );
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.INFERRED
        );
        return finding;
    }

    private static void addCoverageDetailIfNeeded(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        Date scanDate,
        AuditCollectionResult collectionResult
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
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildCoverageDetailKey(
            securityScanId,
            scanDate,
            coverageStatus
        );
        detail.Section__c = SECTION;
        detail.MetricKey__c = COVERAGE_CHECK_METRIC_KEY;
        detail.FindingKey__c = buildFindingKey(COVERAGE_RULE_KEY, scanDate);
        detail.DetailType__c = 'Source Coverage Check';
        detail.SubjectName__c = 'Setup Audit Trail';
        detail.SubjectUsername__c = 'Source coverage';
        detail.SourceObjectApiName__c = 'SetupAuditTrail';
        detail.SourceRecordName__c = 'Setup Audit Trail coverage';
        detail.Status__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'Unavailable'
            : 'Partial coverage';
        detail.LastObservedAt__c = System.now();
        detail.Application__c = safeDetailText(
            buildCoverageReason(collectionResult),
            255
        );
        detail.Platform__c = 'Setup Audit Trail';
        detail.LoginType__c = coverageStatus;
        detail.ApiType__c = 'Setup Audit Trail';
        if (collectionResult.capacityTruncated == true) {
            detail.ApiType__c = 'capacity_truncated';
        }
        detail.RiskLevel__c = coverageStatus == COVERAGE_STATUS_UNAVAILABLE
            ? 'High'
            : 'Medium';
        detail.Evidence__c =
            'Setup Audit Trail coverage check. CoverageStatus=' +
            coverageStatus +
            '. Reason=' +
            buildCoverageReason(collectionResult) +
            (coverageStatus == COVERAGE_STATUS_UNAVAILABLE
                ? ' Count metrics were not persisted for this scan.'
                : ' Available records were processed with incomplete source context.') +
            ' No secrets, tokens, session identifiers, raw IP addresses or raw sensitive Setup values are stored.';
        detail.Recommendation__c = 'Review Setup Audit Trail visibility and treat this scan as incomplete until source coverage is restored.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        details.add(detail);
    }

    private static String getLowerBoundEvidenceSuffix(
        Boolean capacityTruncated
    ) {
        return capacityTruncated == true
            ? ' The observed count is a lower bound because the 90-day source exceeded 1,000 rows; zero does not establish absence.'
            : '';
    }

    private static Security_Finding__c buildFinding(
        Id securityScanId,
        Date scanDate,
        String ruleKey,
        String title,
        String severity,
        Integer riskScore,
        String evidence,
        String recommendation
    ) {
        String findingKey = buildFindingKey(ruleKey, scanDate);
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = findingKey;
        finding.FindingFingerprint__c = buildFingerprint(ruleKey, scanDate);
        finding.Title__c = title;
        finding.Category__c = 'Other';
        finding.Severity__c = severity;
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = riskScore;
        finding.Evidence__c =
            evidence +
            ' No secrets, tokens, session identifiers, raw IP addresses or raw sensitive Setup values are stored.';
        finding.Recommendation__c = recommendation;
        finding.SourceObjectApiName__c = 'SetupAuditTrail';
        finding.SourceRecordName__c = 'Setup Audit Trail';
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

    private static Boolean isWithinDays(AuditRecord record, Integer days) {
        return record != null &&
            record.createdDate != null &&
            record.createdDate >= System.now().addDays(-days);
    }

    private static Boolean isSensitiveChange(AuditRecord record) {
        String text = getSearchText(record);
        return text.contains('user') ||
            text.contains('profile') ||
            text.contains('permission set') ||
            text.contains('permission') ||
            text.contains('connected app') ||
            text.contains('oauth') ||
            text.contains('login') ||
            text.contains('session') ||
            text.contains('security') ||
            text.contains('named credential') ||
            text.contains('external credential') ||
            text.contains('certificate') ||
            text.contains('remote site') ||
            text.contains('cors') ||
            text.contains('content security policy') ||
            text.contains('csp') ||
            text.contains('site') ||
            text.contains('network') ||
            text.contains('experience');
    }

    private static Boolean isAdminOrDelegatedAdminChange(AuditRecord record) {
        String text = getSearchText(record);
        return text.contains('admin') || text.contains('delegated');
    }

    private static Boolean isSecurityCriticalChange(AuditRecord record) {
        String text = getSearchText(record);
        return text.contains('profile') ||
            text.contains('permission') ||
            text.contains('security') ||
            text.contains('session') ||
            text.contains('login') ||
            text.contains('oauth') ||
            text.contains('connected app') ||
            text.contains('named credential') ||
            text.contains('external credential') ||
            text.contains('certificate');
    }

    private static String getRiskLevel(AuditRecord record) {
        if (isSecurityCriticalChange(record)) {
            return 'High';
        }

        if (
            isSensitiveChange(record) || isAdminOrDelegatedAdminChange(record)
        ) {
            return 'Medium';
        }

        return 'Info';
    }

    private static String getRiskStatus(AuditRecord record) {
        String riskLevel = getRiskLevel(record);

        if (riskLevel == 'High') {
            return 'High risk review';
        }

        if (riskLevel == 'Medium') {
            return 'Review required';
        }

        return 'Observed';
    }

    private static String buildRiskReason(AuditRecord record) {
        if (isSecurityCriticalChange(record)) {
            return 'Permission, profile, login, session, security or credential related Setup change.';
        }

        if (isAdminOrDelegatedAdminChange(record)) {
            return 'Admin or delegated-admin-related Setup change.';
        }

        if (isSensitiveChange(record)) {
            return 'Sensitive Setup change category.';
        }

        return 'Recent Setup change inventory.';
    }

    private static String getRecommendation(AuditRecord record) {
        if (isSecurityCriticalChange(record)) {
            return 'Review whether this permission/security configuration change was expected.';
        }

        return 'Review this Setup change and confirm it matches an approved change request.';
    }

    private static String buildEvidence(AuditRecord record) {
        return 'ChangeDate=' +
            String.valueOf(record.createdDate) +
            '; Action=' +
            getActionDisplay(record) +
            '; Display=' +
            getDisplayText(record) +
            '; Section=' +
            getSectionDisplay(record) +
            '; ResponsibleUser=' +
            getResponsibleDisplayName(record) +
            '; ResponsibleUsername=' +
            getResponsibleUsername(record) +
            '; Reason=' +
            buildRiskReason(record) +
            '. No secrets, tokens, session identifiers, raw IP addresses or raw sensitive Setup values are stored.';
    }

    private static String getSearchText(AuditRecord record) {
        if (record == null) {
            return '';
        }

        return normalise(
            String.valueOf(record.action) +
                ' ' +
                String.valueOf(record.displayText) +
                ' ' +
                String.valueOf(record.section)
        );
    }

    private static String getActionDisplay(AuditRecord record) {
        return String.isBlank(record == null ? null : record.action)
            ? 'Setup change'
            : record.action.left(255);
    }

    private static String getDisplayText(AuditRecord record) {
        return String.isBlank(record == null ? null : record.displayText)
            ? 'No display text captured'
            : record.displayText.left(255);
    }

    private static String getSectionDisplay(AuditRecord record) {
        return String.isBlank(record == null ? null : record.section)
            ? 'Setup'
            : record.section.left(255);
    }

    private static String getResponsibleDisplayName(AuditRecord record) {
        return String.isBlank(record == null ? null : record.createdByName)
            ? 'User not exposed'
            : record.createdByName.left(255);
    }

    private static String getResponsibleUsername(AuditRecord record) {
        return String.isBlank(record == null ? null : record.createdByUsername)
            ? 'Username not exposed'
            : record.createdByUsername.left(255);
    }

    private static Boolean shouldPersistCountMetrics(
        AuditCollectionResult collectionResult
    ) {
        return getCoverageStatus(collectionResult) !=
            COVERAGE_STATUS_UNAVAILABLE;
    }

    private static Boolean hasLimitedCoverage(
        AuditCollectionResult collectionResult
    ) {
        String coverageStatus = getCoverageStatus(collectionResult);
        return coverageStatus == COVERAGE_STATUS_PARTIAL ||
            coverageStatus == COVERAGE_STATUS_UNAVAILABLE;
    }

    private static String getCoverageStatus(
        AuditCollectionResult collectionResult
    ) {
        if (
            collectionResult == null ||
            String.isBlank(collectionResult.coverageStatus)
        ) {
            return COVERAGE_STATUS_AVAILABLE;
        }

        if (collectionResult.coverageStatus == COVERAGE_STATUS_PARTIAL) {
            return COVERAGE_STATUS_PARTIAL;
        }

        if (collectionResult.coverageStatus == COVERAGE_STATUS_UNAVAILABLE) {
            return COVERAGE_STATUS_UNAVAILABLE;
        }

        return COVERAGE_STATUS_AVAILABLE;
    }

    private static String buildCoverageReason(
        AuditCollectionResult collectionResult
    ) {
        AuditCollectionResult safeResult = normaliseCollectionResult(
            collectionResult
        );

        return String.join(safeResult.coverageNotes, ' ');
    }

    private static String buildCoverageDetailKey(
        Id securityScanId,
        Date scanDate,
        String coverageStatus
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            COVERAGE_CHECK_METRIC_KEY +
            '|' +
            String.valueOf(scanDate) +
            '|' +
            String.valueOf(coverageStatus);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            COVERAGE_CHECK_METRIC_KEY +
            ':' +
            digest.left(24);
    }

    private static AuditCollectionResult normaliseCollectionResult(
        AuditCollectionResult collectionResult
    ) {
        AuditCollectionResult result = collectionResult == null
            ? new AuditCollectionResult()
            : collectionResult;

        if (result.records == null) {
            result.records = new List<AuditRecord>();
        }

        if (result.coverageNotes == null) {
            result.coverageNotes = new List<String>();
        }

        if (!hasLimitedCoverage(result)) {
            result.coverageStatus = COVERAGE_STATUS_AVAILABLE;
        }

        if (result.coverageNotes.isEmpty()) {
            if (result.coverageStatus == COVERAGE_STATUS_PARTIAL) {
                result.coverageNotes.add(
                    'Setup Audit Trail source coverage was incomplete.'
                );
            } else if (result.coverageStatus == COVERAGE_STATUS_UNAVAILABLE) {
                result.coverageNotes.add(
                    'Setup Audit Trail source coverage was unavailable.'
                );
            } else {
                result.coverageNotes.add(
                    'Setup Audit Trail coverage was collected normally.'
                );
            }
        }

        return result;
    }

    @TestVisible
    private static String describeAuditRecordForTest(AuditRecord record) {
        return String.join(
            new List<String>{
                String.valueOf(isWithinDays(record, 7)),
                String.valueOf(isWithinDays(record, 30)),
                String.valueOf(isWithinDays(record, 90)),
                String.valueOf(isSensitiveChange(record)),
                String.valueOf(isAdminOrDelegatedAdminChange(record)),
                String.valueOf(isSecurityCriticalChange(record)),
                getRiskLevel(record),
                getRiskStatus(record),
                buildRiskReason(record),
                getRecommendation(record),
                buildEvidence(record),
                getActionDisplay(record),
                getDisplayText(record),
                getSectionDisplay(record),
                getResponsibleDisplayName(record),
                getResponsibleUsername(record),
                sanitiseText(
                    'access_token refresh_token sessionId client_secret password'
                )
            },
            '|'
        );
    }

    @TestVisible
    private static String buildFindingKey(String ruleKey, Date scanDate) {
        return ruleKey + ':' + buildFingerprint(ruleKey, scanDate).left(24);
    }

    private static String buildFingerprint(String ruleKey, Date scanDate) {
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(ruleKey)
            )
        );
    }

    @TestVisible
    private static String buildDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        AuditRecord record
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            detailType +
            '|' +
            String.valueOf(record == null ? null : record.auditId) +
            '|' +
            getActionDisplay(record);
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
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

    private static void addFieldIfAvailable(
        List<String> selectedFields,
        Map<String, Schema.SObjectField> fieldMap,
        String fieldName,
        List<String> missingFields
    ) {
        if (fieldMap.containsKey(fieldName)) {
            selectedFields.add(fieldName);
            return;
        }

        if (missingFields != null) {
            missingFields.add(fieldName);
        }
    }

    private static String readString(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : String.valueOf(value);
        } catch (Exception ex) {
            return null;
        }
    }

    private static Id readId(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : (Id) value;
        } catch (Exception ex) {
            return null;
        }
    }

    private static Datetime readDatetime(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : (Datetime) value;
        } catch (Exception ex) {
            return null;
        }
    }

    private static String sanitiseText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String safeValue = value;
        safeValue = safeValue.replaceAll('(?i)access[_-]?token', '[redacted]');
        safeValue = safeValue.replaceAll('(?i)refresh[_-]?token', '[redacted]');
        safeValue = safeValue.replaceAll('(?i)session[_-]?id', '[redacted]');
        safeValue = safeValue.replaceAll('(?i)client[_-]?secret', '[redacted]');
        safeValue = safeValue.replaceAll('(?i)password', '[redacted]');
        return SecurityIpAddressSanitizer.redact(safeValue).left(255);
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
