public inherited sharing class SecurityEvidenceType {
    public class SecurityEvidenceTypeException extends Exception {
    }

    public static final String OBSERVED = 'Observed';
    public static final String INFERRED = 'Inferred';
    public static final String POLICY_DRIFT = 'Policy Drift';

    private static final Set<String> VALID_VALUES = new Set<String>{
        OBSERVED,
        INFERRED,
        POLICY_DRIFT
    };

    public static String defaultForFinding() {
        return INFERRED;
    }

    public static String defaultForDetail() {
        return OBSERVED;
    }

    public static Boolean isValid(String value) {
        return value != null && VALID_VALUES.contains(value);
    }

    public static void setFindingType(
        Security_Finding__c finding,
        String evidenceType
    ) {
        if (finding == null) {
            return;
        }

        finding.Evidence_Type__c = resolveValue(
            evidenceType,
            defaultForFinding()
        );
    }

    public static void setDetailType(
        Security_Scan_Detail__c detail,
        String evidenceType
    ) {
        if (detail == null) {
            return;
        }

        detail.Evidence_Type__c = resolveValue(
            evidenceType,
            defaultForDetail()
        );
    }

    public static void prepareFindings(List<Security_Finding__c> findings) {
        if (findings == null || findings.isEmpty()) {
            return;
        }

        for (Security_Finding__c finding : findings) {
            if (finding == null) {
                continue;
            }

            if (String.isBlank(finding.Evidence_Type__c)) {
                finding.Evidence_Type__c = defaultForFinding();
                continue;
            }

            if (!isValid(finding.Evidence_Type__c)) {
                finding.addError(
                    buildInvalidValueMessage(finding.Evidence_Type__c)
                );
            }
        }
    }

    public static void prepareDetails(List<Security_Scan_Detail__c> details) {
        if (details == null || details.isEmpty()) {
            return;
        }

        for (Security_Scan_Detail__c detail : details) {
            if (detail == null) {
                continue;
            }

            if (String.isBlank(detail.Evidence_Type__c)) {
                detail.Evidence_Type__c = defaultForDetail();
                continue;
            }

            if (!isValid(detail.Evidence_Type__c)) {
                detail.addError(
                    buildInvalidValueMessage(detail.Evidence_Type__c)
                );
            }
        }
    }

    private static String resolveValue(
        String evidenceType,
        String defaultValue
    ) {
        if (String.isBlank(evidenceType)) {
            return defaultValue;
        }

        if (!isValid(evidenceType)) {
            throw new SecurityEvidenceTypeException(
                buildInvalidValueMessage(evidenceType)
            );
        }

        return evidenceType;
    }

    private static String buildInvalidValueMessage(String evidenceType) {
        return 'Invalid Evidence Type value "' +
            SecurityIpAddressSanitizer.redact(String.valueOf(evidenceType)) +
            '". Supported values are: ' +
            OBSERVED +
            ', ' +
            INFERRED +
            ', ' +
            POLICY_DRIFT +
            '.';
    }
}
