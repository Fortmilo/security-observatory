public inherited sharing class SecurityScanDmlHeadroomService {
    private static final Integer FIXED_POST_SCANNER_ROWS = 26;
    private static final Integer FINAL_SEGMENT_ROWS = 1022;
    private static final String CAPACITY_REASON = 'capacity_truncated';
    private static final Map<String, Integer> MANDATORY_ROWS_BY_SCANNER = new Map<String, Integer>{
        'health_check' => 7,
        'user_security' => 10,
        'auth_sessions' => 13,
        'login_history' => 12,
        'identity_policy_drift' => 12,
        'delegated_admin' => 7,
        'login_access' => 9
    };
    private static final Map<String, String> METRIC_PREFIX_BY_SCANNER = new Map<String, String>{
        'health_check' => 'healthcheck',
        'user_security' => 'users',
        'auth_sessions' => 'sessions',
        'login_history' => 'logins',
        'identity_policy_drift' => 'identity',
        'delegated_admin' => 'delegated_admin',
        'login_access' => 'login_access'
    };

    private static SegmentContext segmentContext;
    @TestVisible
    private static Integer testAdditionalUsedDmlRows;
    @TestVisible
    private static Integer contextEnterCountForTest = 0;
    @TestVisible
    private static Integer contextClearCountForTest = 0;

    public class DmlHeadroomException extends Exception {
    }

    private class SegmentContext {
        String scannerKey;
        Integer scannersRemaining;
        Integer downstreamMandatoryRows;
        Boolean finalSegment;
    }

    public static void enterSegmentScanner(
        List<String> planKeys,
        Integer currentIndex,
        Integer endIndex,
        Boolean finalSegment
    ) {
        if (
            planKeys == null ||
            currentIndex == null ||
            endIndex == null ||
            currentIndex < 0 ||
            currentIndex > endIndex ||
            endIndex >= planKeys.size() ||
            !MANDATORY_ROWS_BY_SCANNER.containsKey(planKeys[currentIndex])
        ) {
            throw new DmlHeadroomException(
                'Scanner DML headroom is unavailable.'
            );
        }

        SegmentContext nextContext = new SegmentContext();
        nextContext.scannerKey = planKeys[currentIndex];
        nextContext.scannersRemaining = endIndex - currentIndex + 1;
        nextContext.finalSegment = finalSegment == true;
        nextContext.downstreamMandatoryRows = 0;
        for (Integer index = currentIndex + 1; index <= endIndex; index++) {
            Integer bound = MANDATORY_ROWS_BY_SCANNER.get(planKeys[index]);
            if (bound != null) {
                nextContext.downstreamMandatoryRows += bound;
            }
        }
        segmentContext = nextContext;
        if (Test.isRunningTest()) {
            contextEnterCountForTest++;
        }
    }

    public static void clearSegmentContext() {
        segmentContext = null;
        if (Test.isRunningTest()) {
            contextClearCountForTest++;
        }
    }

    @TestVisible
    private static Boolean hasSegmentContextForTest() {
        return segmentContext != null;
    }

    @TestVisible
    private static Integer getMandatoryBound(String scannerKey) {
        return MANDATORY_ROWS_BY_SCANNER.get(scannerKey);
    }

    public static Boolean isGuardedScanner(String scannerKey) {
        return MANDATORY_ROWS_BY_SCANNER.containsKey(scannerKey);
    }

    @TestVisible
    private static Integer getPostReserve(
        Integer scannersRemaining,
        Boolean finalSegment
    ) {
        if (scannersRemaining == null || scannersRemaining < 1) {
            throw new DmlHeadroomException(
                'Scanner DML headroom is unavailable.'
            );
        }
        return scannersRemaining +
            FIXED_POST_SCANNER_ROWS +
            (finalSegment == true ? FINAL_SEGMENT_ROWS : 0);
    }

    public static void requireMandatoryHeadroom(
        String scannerKey,
        Integer ownMandatoryRows
    ) {
        validateScanner(scannerKey);
        Integer mandatoryRows = MANDATORY_ROWS_BY_SCANNER.get(scannerKey);
        if (ownMandatoryRows == null || ownMandatoryRows != mandatoryRows) {
            throw new DmlHeadroomException(
                'Scanner DML headroom is unavailable.'
            );
        }
        Integer postReserve = segmentContext == null
            ? 0
            : getPostReserve(
                  segmentContext.scannersRemaining,
                  segmentContext.finalSegment
              );
        if (getRemainingRows() < ownMandatoryRows + postReserve) {
            throw new DmlHeadroomException(
                'Scanner DML headroom is unavailable.'
            );
        }
    }

    public static Integer getOptionalCapacity(
        String scannerKey,
        Integer remainingOwnMandatoryRows
    ) {
        validateScanner(scannerKey);
        Integer mandatoryRows = MANDATORY_ROWS_BY_SCANNER.get(scannerKey);
        if (
            remainingOwnMandatoryRows == null ||
            remainingOwnMandatoryRows < 0 ||
            remainingOwnMandatoryRows > mandatoryRows
        ) {
            throw new DmlHeadroomException(
                'Scanner DML headroom is unavailable.'
            );
        }
        Integer downstreamRows = segmentContext == null
            ? 0
            : segmentContext.downstreamMandatoryRows;
        Integer postReserve = segmentContext == null
            ? 0
            : getPostReserve(
                  segmentContext.scannersRemaining,
                  segmentContext.finalSegment
              );
        return Math.max(
            0,
            getRemainingRows() -
                remainingOwnMandatoryRows -
                downstreamRows -
                postReserve
        );
    }

    public static List<Security_Finding__c> selectFindings(
        List<Security_Finding__c> pinned,
        List<Security_Finding__c> optionalRows,
        Integer optionalCapacity
    ) {
        List<Security_Finding__c> selected = new List<Security_Finding__c>();
        if (pinned != null) {
            selected.addAll(pinned);
        }
        if (optionalRows != null) {
            Integer limitRows = Math.max(
                0,
                optionalCapacity == null ? 0 : optionalCapacity
            );
            for (
                Integer index = 0;
                index < optionalRows.size() &&
                index < limitRows;
                index++
            ) {
                selected.add(optionalRows[index]);
            }
        }
        return selected;
    }

    public static List<Security_Scan_Detail__c> selectDetails(
        List<Security_Scan_Detail__c> pinned,
        List<Security_Scan_Detail__c> optionalRows,
        Integer optionalCapacity
    ) {
        List<Security_Scan_Detail__c> selected = new List<Security_Scan_Detail__c>();
        if (pinned != null) {
            selected.addAll(pinned);
        }
        if (optionalRows != null) {
            Integer limitRows = Math.max(
                0,
                optionalCapacity == null ? 0 : optionalCapacity
            );
            for (
                Integer index = 0;
                index < optionalRows.size() &&
                index < limitRows;
                index++
            ) {
                selected.add(optionalRows[index]);
            }
        }
        return selected;
    }

    public static Security_Scan_Detail__c buildCapacityCoverageDetail(
        Id scanId,
        String scannerKey,
        String section,
        Integer retainedOptionalRows,
        Integer trimmedOptionalRows
    ) {
        validateScanner(scannerKey);
        if (
            scanId == null ||
            String.isBlank(section) ||
            retainedOptionalRows == null ||
            retainedOptionalRows < 0 ||
            trimmedOptionalRows == null ||
            trimmedOptionalRows < 1
        ) {
            throw new DmlHeadroomException(
                'Scanner DML headroom is unavailable.'
            );
        }
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c =
            scannerKey +
            '_source_coverage_gap:' +
            String.valueOf(scanId);
        detail.Section__c = section;
        detail.MetricKey__c =
            METRIC_PREFIX_BY_SCANNER.get(scannerKey) + '.source_coverage_gap';
        detail.DetailType__c = 'Source Coverage Check';
        detail.SubjectName__c = 'Retained scanner evidence';
        detail.Status__c = 'incomplete';
        detail.ApiType__c = CAPACITY_REASON;
        detail.Count__c = retainedOptionalRows;
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c =
            'Transaction capacity limited retained optional evidence. Retained optional rows=' +
            retainedOptionalRows +
            '; omitted optional rows=' +
            trimmedOptionalRows +
            '. Aggregate metrics use the observed bounded source population.';
        detail.Recommendation__c = 'Review retained evidence as incomplete and rerun when sufficient transaction capacity is available.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static void validateScanner(String scannerKey) {
        if (
            !MANDATORY_ROWS_BY_SCANNER.containsKey(scannerKey) ||
            (segmentContext != null &&
            segmentContext.scannerKey != scannerKey)
        ) {
            throw new DmlHeadroomException(
                'Scanner DML headroom is unavailable.'
            );
        }
    }

    private static Integer getRemainingRows() {
        return Limits.getLimitDmlRows() -
            Limits.getDmlRows() -
            (Test.isRunningTest() && testAdditionalUsedDmlRows != null
                ? testAdditionalUsedDmlRows
                : 0);
    }
}
