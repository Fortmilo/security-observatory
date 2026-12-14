public inherited sharing class SecurityScanRetentionPolicyService {
    private static final String UNAVAILABLE_REASON = 'Retention policy is unavailable because the org classification or evidence detail could not be validated safely.';
    private static final Integer FAILED_TREE_CAP = 1;
    private static final Integer MIN_COMPLETED_TREE_CAP = 1;
    private static final Integer MAX_COMPLETED_TREE_CAP = 10;

    public class RetentionPolicyResult {
        public String classification;
        public String evidenceDetailLevel;
        public Integer completedTreeCap;
        public Integer failedTreeCap;
        public Boolean everythingAllowed;
        public Boolean comparisonPairPossible;
        public Boolean available;
        public String safeUnavailableReason;
    }

    public static RetentionPolicyResult resolve(
        String classification,
        String evidenceDetailLevel
    ) {
        String safeClassification = normaliseClassification(classification);
        String safeEvidenceDetail = normaliseEvidenceDetail(
            evidenceDetailLevel
        );

        if (safeClassification == null || safeEvidenceDetail == null) {
            return unavailablePolicy(safeClassification, safeEvidenceDetail);
        }

        if (
            safeClassification == 'Unknown' &&
            safeEvidenceDetail == 'Everything'
        ) {
            return unavailablePolicy(safeClassification, safeEvidenceDetail);
        }

        return availablePolicy(
            safeClassification,
            safeEvidenceDetail,
            resolveCompatibilityCompletedTreeCap(
                safeClassification,
                safeEvidenceDetail
            )
        );
    }

    public static RetentionPolicyResult resolve(
        String classification,
        String evidenceDetailLevel,
        Integer configuredRetentionMaximum
    ) {
        String safeClassification = normaliseClassification(classification);
        String safeEvidenceDetail = normaliseEvidenceDetail(
            evidenceDetailLevel
        );

        if (
            safeClassification == null ||
            safeEvidenceDetail == null ||
            !isValidCompletedTreeCap(configuredRetentionMaximum)
        ) {
            return unavailablePolicy(safeClassification, safeEvidenceDetail);
        }

        if (
            safeClassification == 'Unknown' &&
            safeEvidenceDetail == 'Everything'
        ) {
            return unavailablePolicy(safeClassification, safeEvidenceDetail);
        }

        Integer completedTreeCap = safeClassification == 'DeveloperEdition' &&
            safeEvidenceDetail == 'Everything'
            ? 1
            : configuredRetentionMaximum;

        return availablePolicy(
            safeClassification,
            safeEvidenceDetail,
            completedTreeCap
        );
    }

    private static RetentionPolicyResult availablePolicy(
        String safeClassification,
        String safeEvidenceDetail,
        Integer completedTreeCap
    ) {
        RetentionPolicyResult result = new RetentionPolicyResult();
        result.classification = safeClassification;
        result.evidenceDetailLevel = safeEvidenceDetail;
        result.completedTreeCap = completedTreeCap;
        result.failedTreeCap = getFailedTreeCap();
        result.everythingAllowed = safeClassification != 'Unknown';
        result.comparisonPairPossible = completedTreeCap >= 2;
        result.available = true;
        result.safeUnavailableReason = null;
        return result;
    }

    public static Integer getFailedTreeCap() {
        return FAILED_TREE_CAP;
    }

    private static Integer resolveCompatibilityCompletedTreeCap(
        String classification,
        String evidenceDetailLevel
    ) {
        if (classification == 'Production') {
            return 3;
        }

        if (
            classification == 'Sandbox' ||
            classification == 'DeveloperEdition'
        ) {
            return evidenceDetailLevel == 'Everything' ? 1 : 2;
        }

        return 1;
    }

    private static Boolean isValidCompletedTreeCap(Integer completedTreeCap) {
        return completedTreeCap != null &&
            completedTreeCap >= MIN_COMPLETED_TREE_CAP &&
            completedTreeCap <= MAX_COMPLETED_TREE_CAP;
    }

    private static RetentionPolicyResult unavailablePolicy(
        String safeClassification,
        String safeEvidenceDetail
    ) {
        RetentionPolicyResult result = new RetentionPolicyResult();
        result.classification = safeClassification == null
            ? 'Unknown'
            : safeClassification;
        result.evidenceDetailLevel = safeEvidenceDetail;
        result.completedTreeCap = null;
        result.failedTreeCap = null;
        result.everythingAllowed = false;
        result.comparisonPairPossible = false;
        result.available = false;
        result.safeUnavailableReason = UNAVAILABLE_REASON;
        return result;
    }

    private static String normaliseClassification(String classification) {
        if (String.isBlank(classification)) {
            return null;
        }

        String candidate = classification.trim();
        if (candidate.equals('Production')) {
            return 'Production';
        }
        if (candidate.equals('Sandbox')) {
            return 'Sandbox';
        }
        if (candidate.equals('DeveloperEdition')) {
            return 'DeveloperEdition';
        }
        if (candidate.equals('Unknown')) {
            return 'Unknown';
        }

        return null;
    }

    private static String normaliseEvidenceDetail(String evidenceDetailLevel) {
        if (String.isBlank(evidenceDetailLevel)) {
            return null;
        }

        String candidate = evidenceDetailLevel.trim();
        if (candidate.equals('TopIssues')) {
            return 'TopIssues';
        }
        if (candidate.equals('Balanced')) {
            return 'Balanced';
        }
        if (candidate.equals('Everything')) {
            return 'Everything';
        }

        return null;
    }
}
