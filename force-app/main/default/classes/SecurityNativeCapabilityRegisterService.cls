public inherited sharing class SecurityNativeCapabilityRegisterService {
    public static final String COVERAGE_TYPE_SALESFORCE_NATIVE = 'Salesforce Native Capability';
    public static final String COVERAGE_TYPE_OBSERVATORY_VISIBILITY = 'Observatory-added Visibility';
    public static final String COVERAGE_TYPE_SBS_ALIGNED = 'SBS-aligned Evidence';
    public static final String COVERAGE_TYPE_EXTENDED_CHECK = 'Extended Check';
    public static final String COVERAGE_TYPE_MANUAL_VERIFICATION = 'Manual Verification';

    public static final String POSTURE_STATE_NOT_EVALUATED = 'Not Evaluated';

    public static final String SBS_ALIGNMENT_SBS_ALIGNED = 'SBS-aligned Evidence';
    public static final String SBS_ALIGNMENT_PARTIAL_EVIDENCE = 'Partial Evidence';
    public static final String SBS_ALIGNMENT_EXTENDED_CHECK = 'Extended Check';

    private static final String EXTENDED_CHECK_NOT_APPLICABLE = 'Not applicable';

    public class CapabilityRow {
        @AuraEnabled
        public String capabilityKey;
        @AuraEnabled
        public String capabilityLabel;
        @AuraEnabled
        public String nativeSource;
        @AuraEnabled
        public String observatoryValue;
        @AuraEnabled
        public String evidenceSource;
        @AuraEnabled
        public String coverageType;
        @AuraEnabled
        public String postureState;
        @AuraEnabled
        public String verificationPath;
        @AuraEnabled
        public String limitation;
        @AuraEnabled
        public String scannerFamilyKey;
        @AuraEnabled
        public String sbsAlignmentType;
        @AuraEnabled
        public String extendedCheckReason;
    }

    public static List<CapabilityRow> getCapabilities() {
        return new List<CapabilityRow>{
            buildCapability(
                'health_check',
                'Health Check',
                'Salesforce Health Check',
                'Connects the native baseline score and risk categories to the Observatory evidence view.',
                'Tooling API Health Check risk source and retained scan evidence',
                COVERAGE_TYPE_SBS_ALIGNED,
                POSTURE_STATE_NOT_EVALUATED,
                'Setup > Health Check',
                'Health Check is one Salesforce baseline and does not represent complete security posture.',
                'health_check',
                SBS_ALIGNMENT_SBS_ALIGNED,
                EXTENDED_CHECK_NOT_APPLICABLE
            ),
            buildCapability(
                'setup_audit_trail',
                'Setup Audit Trail',
                'Salesforce Setup Audit Trail',
                'Surfaces a small read-only audit-window signal for recent sensitive setup activity.',
                'Setup Audit Trail inspected window and retained sanitised scan evidence',
                COVERAGE_TYPE_EXTENDED_CHECK,
                POSTURE_STATE_NOT_EVALUATED,
                'Setup > View Setup Audit Trail',
                'The source reflects only the inspected audit window and stores sanitised evidence only.',
                'setup_audit',
                SBS_ALIGNMENT_EXTENDED_CHECK,
                'Observatory-only native audit-window visibility outside direct SBS mapping in this first slice.'
            ),
            buildCapability(
                'connected_apps',
                'Connected Apps',
                'Salesforce Connected App setup',
                'Keeps Connected App inventory and delegated-access correlation visible in one source label.',
                'ConnectedApplication inventory source and retained sanitised scan evidence',
                COVERAGE_TYPE_SALESFORCE_NATIVE,
                POSTURE_STATE_NOT_EVALUATED,
                'Setup > App Manager and Setup > Connected Apps > Manage Connected Apps',
                'External Client Apps are not inventoried in v1; zero Connected App inventory is not complete native coverage.',
                'connected_apps',
                SBS_ALIGNMENT_PARTIAL_EVIDENCE,
                EXTENDED_CHECK_NOT_APPLICABLE
            ),
            buildCapability(
                'oauth_usage',
                'OAuth Usage',
                'Salesforce OAuth usage',
                'Shows delegated-access usage context next to app inventory without exposing sensitive values.',
                'OAuth usage source and retained sanitised scan evidence',
                COVERAGE_TYPE_OBSERVATORY_VISIBILITY,
                POSTURE_STATE_NOT_EVALUATED,
                'Setup > Connected Apps OAuth Usage',
                'Usage evidence is not complete Connected App or External Client App configuration inventory.',
                'oauth_tokens',
                SBS_ALIGNMENT_PARTIAL_EVIDENCE,
                EXTENDED_CHECK_NOT_APPLICABLE
            ),
            buildCapability(
                'named_credentials',
                'Named Credentials',
                'Salesforce Named Credential setup metadata',
                'Labels credential inventory separately from endpoint trust and keeps setup review paths visible.',
                'Named Credential metadata source and retained sanitised scan evidence',
                COVERAGE_TYPE_SALESFORCE_NATIVE,
                POSTURE_STATE_NOT_EVALUATED,
                'Setup > Named Credentials',
                'Credential values are not exposed; unavailable metadata visibility is not a favourable posture result.',
                'named_credentials',
                SBS_ALIGNMENT_PARTIAL_EVIDENCE,
                EXTENDED_CHECK_NOT_APPLICABLE
            ),
            buildCapability(
                'external_credentials',
                'External Credentials',
                'Salesforce External Credential setup metadata',
                'Labels principal setup visibility separately from Named Credential endpoint inventory.',
                'External Credential metadata source and retained sanitised scan evidence',
                COVERAGE_TYPE_SALESFORCE_NATIVE,
                POSTURE_STATE_NOT_EVALUATED,
                'Setup > Named Credentials > External Credentials',
                'Authentication principal readiness may require manual setup review; no credential values are exposed.',
                'named_credentials',
                SBS_ALIGNMENT_PARTIAL_EVIDENCE,
                EXTENDED_CHECK_NOT_APPLICABLE
            ),
            buildCapability(
                'certificates',
                'Certificates',
                'Salesforce certificate metadata',
                'Keeps certificate inventory and expiry context visible without exposing certificate contents.',
                'Certificate metadata source and retained sanitised scan evidence',
                COVERAGE_TYPE_SALESFORCE_NATIVE,
                POSTURE_STATE_NOT_EVALUATED,
                'Setup > Certificate and Key Management',
                'No certificate contents or key material are exposed; expiry context is not proof of endpoint safety.',
                'certificates',
                SBS_ALIGNMENT_PARTIAL_EVIDENCE,
                EXTENDED_CHECK_NOT_APPLICABLE
            )
        };
    }

    private static CapabilityRow buildCapability(
        String capabilityKey,
        String capabilityLabel,
        String nativeSource,
        String observatoryValue,
        String evidenceSource,
        String coverageType,
        String postureState,
        String verificationPath,
        String limitation,
        String scannerFamilyKey,
        String sbsAlignmentType,
        String extendedCheckReason
    ) {
        CapabilityRow row = new CapabilityRow();
        row.capabilityKey = capabilityKey;
        row.capabilityLabel = capabilityLabel;
        row.nativeSource = nativeSource;
        row.observatoryValue = observatoryValue;
        row.evidenceSource = evidenceSource;
        row.coverageType = coverageType;
        row.postureState = postureState;
        row.verificationPath = verificationPath;
        row.limitation = limitation;
        row.scannerFamilyKey = scannerFamilyKey;
        row.sbsAlignmentType = sbsAlignmentType;
        row.extendedCheckReason = extendedCheckReason;
        return row;
    }
}
