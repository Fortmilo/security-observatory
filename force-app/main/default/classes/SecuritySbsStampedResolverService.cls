public inherited sharing class SecuritySbsStampedResolverService {
    // Selected-scan resolver only: callers should resolve one retained scan per invocation.
    // Queries are bounded and the DTO intentionally avoids returning raw Salesforce record IDs.
    public static final String STATUS_NATIVE_ONLY = 'native_only';
    public static final String STATUS_REGISTRY_AVAILABLE = 'stamped_registry_available';
    public static final String STATUS_REGISTRY_EMPTY = 'stamped_registry_empty';
    public static final String STATUS_REGISTRY_MISSING = 'stamped_registry_missing';
    public static final String STATUS_REGISTRY_MISMATCH = 'stamped_registry_mismatch';
    public static final String STATUS_REGISTRY_CONFLICT = 'stamped_registry_conflict';
    public static final String STATUS_RESOLVER_UNAVAILABLE = 'resolver_unavailable';
    public static final String OUTCOME_UNRESOLVED_FOR_VERSION = 'unresolved_for_version';
    public static final String OUTCOME_MISSING_FOR_CONTROL = 'missing_outcome';

    private static final String DETAIL_TYPE_SBS_CONTROL_OUTCOME = 'sbs_control_outcome';
    private static final String STATUS_RISK_EVIDENCE = 'Risk evidence';
    private static final String STATUS_NO_RISK_EVIDENCE = 'No risk evidence surfaced';
    private static final String STATUS_UNKNOWN_ERROR = 'Unknown/Error';
    private static final String STATUS_NOT_ASSESSED = 'Not assessed';
    private static final String HASHED_CONTROL_KEY_PREFIX = 'sbs_control_key_sha256_';
    private static final Integer QUERY_LIMIT = 50000;
    private static final Integer REGISTRY_KEY_MAX_LENGTH = 80;
    private static final Integer STAMP_LABEL_MAX_LENGTH = 80;
    private static final Integer CONTROL_ID_MAX_LENGTH = 120;
    private static final Integer LABEL_MAX_LENGTH = 255;
    private static final Integer HASH_HEX_LENGTH = 32;

    @TestVisible
    private static Boolean forceResolverUnavailableForTest = false;

    private static final Set<String> ALLOWED_COVERAGE_STATUSES = new Set<String>{
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED,
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED,
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK,
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED
    };

    private static final Set<String> ALLOWED_OUTCOME_STATUSES = new Set<String>{
        STATUS_RISK_EVIDENCE,
        STATUS_NO_RISK_EVIDENCE,
        STATUS_UNKNOWN_ERROR,
        STATUS_NOT_ASSESSED
    };

    private static final List<String> FORBIDDEN_TEXT_FRAGMENTS = new List<String>{
        '<xml',
        'raw xml',
        'guidance prose',
        'audit procedure',
        'access token',
        'refresh token',
        'session id',
        'session_id',
        'authorization',
        'bearer ',
        'password',
        'secret',
        'private key',
        'certificate body',
        'raw ip',
        'ip address'
    };

    public class Resolution {
        public Boolean overlayEnabledForRun;
        public String overlayMode;
        public String registryKey;
        public String registryVersionLabel;
        public Datetime registryLoadedAt;
        public Integer mappingRevision;
        public String resolverStatusKey;
        public String limitation;
        public List<ControlDescriptor> controls;
        public Map<String, ControlDescriptor> controlsByMetricKey;
        public List<OutcomeDescriptor> outcomes;
        public Map<String, OutcomeDescriptor> outcomesByMetricKey;
        public List<OutcomeDescriptor> unresolvedOutcomes;
        public List<OutcomeDescriptor> missingOutcomeMarkers;
    }

    public class ControlDescriptor {
        public String controlKey;
        public String controlTitle;
        public String domainLabel;
        public String categoryLabel;
        public String coverageStatus;
        public String scannerFamilyKey;
        public List<String> scannerFamilyKeys;
        public Integer displayOrder;
    }

    public class OutcomeDescriptor {
        public String metricKey;
        public String outcomeStatus;
        public String resolverStatusKey;
        public String findingKey;
        public Integer countValue;
        public String coverageStatus;
        public ControlDescriptor control;
    }

    private class ScanContext {
        Id scanId;
        Boolean sbsEnabledForRun;
        String overlayMode;
        String registryKey;
        String registryVersionLabel;
        Datetime registryLoadedAt;
        Integer mappingRevision;
    }

    private class ResolverUnavailableException extends Exception {
    }

    public static Resolution resolveForScanId(Id scanId) {
        if (scanId == null) {
            return nativeOnlyResolution(
                'No selected scan was supplied; SBS overlay context is not resolved.'
            );
        }

        try {
            List<Security_Scan__c> scans = [
                SELECT
                    Id,
                    SBS_Enabled_For_Run__c,
                    SBS_Overlay_Mode__c,
                    SBS_Registry_Key__c,
                    SBS_Registry_Version__c,
                    SBS_Registry_Loaded_At__c,
                    SBS_Mapping_Revision__c
                FROM Security_Scan__c
                WHERE Id = :scanId
                WITH USER_MODE
                LIMIT 1
            ];
            return scans.isEmpty()
                ? nativeOnlyResolution(
                      'Selected scan was not available; native evidence remains authoritative.'
                  )
                : resolveForScan(scans[0]);
        } catch (Exception ex) {
            return nativeOnlyResolution(
                'Selected scan was not accessible; native evidence remains authoritative.'
            );
        }
    }

    public static Resolution resolveForScan(Security_Scan__c scanRecord) {
        ScanContext scan = buildScanContext(scanRecord);
        if (!isStampedSbsOverlay(scan)) {
            return nativeOnlyResolution(
                'Selected scan does not carry a safe SBS overlay stamp; native evidence remains authoritative.'
            );
        }

        Resolution result = initialiseOverlayResolution(scan);
        try {
            if (
                Test.isRunningTest() && forceResolverUnavailableForTest == true
            ) {
                throw new ResolverUnavailableException(
                    'Forced stamped resolver unavailable state for test.'
                );
            }

            List<Security_SBS_Registry__c> registries = loadRegistriesByStampedKey(
                scan.registryKey
            );
            if (registries.isEmpty()) {
                result.resolverStatusKey = STATUS_REGISTRY_MISSING;
                result.limitation = 'Stamped SBS registry was not available; current registry was not used as fallback.';
                attachOutcomeRows(result, scan.scanId);
                return result;
            }

            // Registry_Key__c is unique/external ID metadata, so duplicates should
            // be impossible; this bounded guard prevents silent selection if that
            // guarantee is ever broken by org shape or metadata drift.
            if (registries.size() > 1) {
                result.resolverStatusKey = STATUS_REGISTRY_CONFLICT;
                result.limitation = 'More than one stamped SBS registry row was visible; no registry was selected.';
                attachOutcomeRows(result, scan.scanId);
                return result;
            }

            Security_SBS_Registry__c registry = registries[0];
            Boolean mismatch = registryStampDiffersFromScan(registry, scan);

            if (mismatch) {
                result.resolverStatusKey = STATUS_REGISTRY_MISMATCH;
                result.limitation = 'Stamped SBS registry metadata differs from the selected scan stamp; no registry labels are returned and current registry was not used as fallback.';
                attachOutcomeRows(result, scan.scanId);
                return result;
            }

            attachControls(result, registry.Id);
            attachOutcomeRows(result, scan.scanId);

            if (result.controls.isEmpty()) {
                result.resolverStatusKey = STATUS_REGISTRY_EMPTY;
                result.limitation = 'Stamped SBS registry was found, but no active controls were available.';
                return result;
            }

            attachMissingOutcomeMarkers(result);
            result.resolverStatusKey = STATUS_REGISTRY_AVAILABLE;
            result.limitation = 'Stamped SBS registry context was resolved from the selected scan stamp.';
            return result;
        } catch (Exception ex) {
            result.resolverStatusKey = STATUS_RESOLVER_UNAVAILABLE;
            result.limitation = 'Stamped SBS registry context was unavailable; no internal error detail is returned.';
            result.controls.clear();
            result.controlsByMetricKey.clear();
            result.outcomes.clear();
            result.outcomesByMetricKey.clear();
            result.unresolvedOutcomes.clear();
            result.missingOutcomeMarkers.clear();
            return result;
        }
    }

    private static ScanContext buildScanContext(Security_Scan__c scanRecord) {
        if (scanRecord == null) {
            return null;
        }

        try {
            ScanContext scan = new ScanContext();
            scan.scanId = scanRecord.Id;
            scan.sbsEnabledForRun = scanRecord.SBS_Enabled_For_Run__c;
            scan.overlayMode = normaliseSensitiveSafeText(
                scanRecord.SBS_Overlay_Mode__c,
                STAMP_LABEL_MAX_LENGTH
            );
            scan.registryKey = normaliseSafeRegistryKey(
                scanRecord.SBS_Registry_Key__c
            );
            scan.registryVersionLabel = normaliseSensitiveSafeText(
                scanRecord.SBS_Registry_Version__c,
                STAMP_LABEL_MAX_LENGTH
            );
            scan.registryLoadedAt = scanRecord.SBS_Registry_Loaded_At__c;
            scan.mappingRevision = normalisePositiveInteger(
                scanRecord.SBS_Mapping_Revision__c
            );
            return scan;
        } catch (Exception ex) {
            return null;
        }
    }

    private static Boolean isStampedSbsOverlay(ScanContext scan) {
        return scan != null &&
            scan.scanId != null &&
            scan.sbsEnabledForRun == true &&
            scan.overlayMode ==
            SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY &&
            !String.isBlank(scan.registryKey);
    }

    private static List<Security_SBS_Registry__c> loadRegistriesByStampedKey(
        String registryKey
    ) {
        return [
            SELECT
                Id,
                Registry_Key__c,
                Version_Label__c,
                Loaded_At__c,
                Mapping_Revision__c
            FROM Security_SBS_Registry__c
            WHERE Registry_Key__c = :registryKey
            WITH USER_MODE
            LIMIT 2
        ];
    }

    private static Boolean registryStampDiffersFromScan(
        Security_SBS_Registry__c registry,
        ScanContext scan
    ) {
        return registry == null ||
            normaliseSafeRegistryKey(registry.Registry_Key__c) !=
            scan.registryKey ||
            normaliseSensitiveSafeText(
                registry.Version_Label__c,
                STAMP_LABEL_MAX_LENGTH
            ) != scan.registryVersionLabel ||
            registry.Loaded_At__c == null ||
            scan.registryLoadedAt == null ||
            registry.Loaded_At__c != scan.registryLoadedAt ||
            (scan.mappingRevision != null &&
            normalisePositiveInteger(registry.Mapping_Revision__c) !=
            scan.mappingRevision);
    }

    private static void attachControls(Resolution result, Id registryId) {
        for (Security_SBS_Control__c controlRecord : [
            SELECT
                Id,
                Registry_Control_Key__c,
                Control_Key__c,
                Control_Title__c,
                Domain_Label__c,
                Category_Label__c,
                Coverage_Status__c,
                Scanner_Family_Key__c,
                Scanner_Family_Keys__c,
                Display_Order__c
            FROM Security_SBS_Control__c
            WHERE Registry__c = :registryId AND Is_Active__c = TRUE
            WITH USER_MODE
            ORDER BY
                Display_Order__c ASC NULLS LAST,
                Control_Key__c ASC NULLS LAST
            LIMIT :QUERY_LIMIT
        ]) {
            ControlDescriptor descriptor = buildControlDescriptor(
                controlRecord
            );
            if (
                descriptor == null ||
                String.isBlank(descriptor.controlKey) ||
                result.controlsByMetricKey.containsKey(descriptor.controlKey)
            ) {
                continue;
            }

            result.controls.add(descriptor);
            result.controlsByMetricKey.put(descriptor.controlKey, descriptor);
        }
    }

    private static void attachOutcomeRows(Resolution result, Id scanId) {
        if (scanId == null) {
            return;
        }

        for (Security_Scan_Detail__c detail : [
            SELECT
                MetricKey__c,
                Status__c,
                FindingKey__c,
                ApiType__c,
                Count__c,
                SBS_Coverage_Status__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailType__c = :DETAIL_TYPE_SBS_CONTROL_OUTCOME
            WITH USER_MODE
            ORDER BY MetricKey__c ASC NULLS LAST, CreatedDate ASC
            LIMIT :QUERY_LIMIT
        ]) {
            OutcomeDescriptor descriptor = buildOutcomeDescriptor(
                detail,
                result.controlsByMetricKey
            );
            if (
                descriptor == null ||
                String.isBlank(descriptor.metricKey) ||
                result.outcomesByMetricKey.containsKey(descriptor.metricKey)
            ) {
                continue;
            }

            result.outcomes.add(descriptor);
            result.outcomesByMetricKey.put(descriptor.metricKey, descriptor);
            if (
                descriptor.resolverStatusKey == OUTCOME_UNRESOLVED_FOR_VERSION
            ) {
                result.unresolvedOutcomes.add(descriptor);
            }
        }
    }

    private static void attachMissingOutcomeMarkers(Resolution result) {
        if (result == null || result.controls == null) {
            return;
        }

        for (ControlDescriptor control : result.controls) {
            if (
                control == null ||
                String.isBlank(control.controlKey) ||
                result.outcomesByMetricKey.containsKey(control.controlKey)
            ) {
                continue;
            }

            OutcomeDescriptor descriptor = new OutcomeDescriptor();
            descriptor.metricKey = control.controlKey;
            descriptor.outcomeStatus = STATUS_UNKNOWN_ERROR;
            descriptor.resolverStatusKey = OUTCOME_MISSING_FOR_CONTROL;
            descriptor.findingKey = null;
            descriptor.countValue = 0;
            descriptor.control = control;
            result.outcomes.add(descriptor);
            result.outcomesByMetricKey.put(descriptor.metricKey, descriptor);
            result.missingOutcomeMarkers.add(descriptor);
        }
    }

    private static ControlDescriptor buildControlDescriptor(
        Security_SBS_Control__c controlRecord
    ) {
        String controlKey = buildStoredControlKey(controlRecord);
        if (String.isBlank(controlKey)) {
            return null;
        }

        ControlDescriptor descriptor = new ControlDescriptor();
        descriptor.controlKey = controlKey;
        descriptor.controlTitle = normalisePublicRegistryLabel(
            controlRecord.Control_Title__c,
            LABEL_MAX_LENGTH
        );
        descriptor.domainLabel = normalisePublicRegistryLabel(
            controlRecord.Domain_Label__c,
            LABEL_MAX_LENGTH
        );
        descriptor.categoryLabel = normalisePublicRegistryLabel(
            controlRecord.Category_Label__c,
            LABEL_MAX_LENGTH
        );
        descriptor.coverageStatus = normaliseCoverageStatus(
            controlRecord.Coverage_Status__c
        );
        SecuritySbsMappingService.CopiedFamilyResolution familyResolution = SecuritySbsMappingService.resolveCopiedFamilyKeys(
            controlRecord.Scanner_Family_Keys__c,
            controlRecord.Scanner_Family_Key__c
        );
        descriptor.scannerFamilyKey = SecuritySbsMappingService.displayCopiedFamilyKeys(
            familyResolution,
            null
        );
        descriptor.scannerFamilyKeys = familyResolution == null ||
            familyResolution.orderedFamilyKeys == null
            ? new List<String>()
            : familyResolution.orderedFamilyKeys.clone();
        descriptor.displayOrder = controlRecord.Display_Order__c == null
            ? null
            : controlRecord.Display_Order__c.intValue();
        return descriptor;
    }

    private static OutcomeDescriptor buildOutcomeDescriptor(
        Security_Scan_Detail__c detail,
        Map<String, ControlDescriptor> controlsByMetricKey
    ) {
        String metricKey = normaliseSafeControlId(detail.MetricKey__c);
        if (String.isBlank(metricKey)) {
            return null;
        }

        ControlDescriptor control = controlsByMetricKey == null
            ? null
            : controlsByMetricKey.get(metricKey);
        OutcomeDescriptor descriptor = new OutcomeDescriptor();
        descriptor.metricKey = metricKey;
        descriptor.outcomeStatus = normaliseOutcomeStatus(detail.Status__c);
        descriptor.findingKey = normaliseSensitiveSafeText(
            detail.FindingKey__c,
            LABEL_MAX_LENGTH
        );
        descriptor.countValue = detail.Count__c == null
            ? null
            : detail.Count__c.intValue();
        descriptor.coverageStatus = normaliseCoverageStatus(
            detail.SBS_Coverage_Status__c
        );
        descriptor.control = control;
        descriptor.resolverStatusKey = control == null
            ? OUTCOME_UNRESOLVED_FOR_VERSION
            : null;
        return descriptor;
    }

    private static Resolution initialiseOverlayResolution(ScanContext scan) {
        Resolution result = initialiseResolution();
        result.overlayEnabledForRun = true;
        result.overlayMode = scan.overlayMode;
        result.registryKey = scan.registryKey;
        result.registryVersionLabel = scan.registryVersionLabel;
        result.registryLoadedAt = scan.registryLoadedAt;
        result.mappingRevision = scan.mappingRevision;
        result.resolverStatusKey = STATUS_RESOLVER_UNAVAILABLE;
        result.limitation = 'Stamped SBS registry context has not been resolved yet.';
        return result;
    }

    private static Resolution nativeOnlyResolution(String limitation) {
        Resolution result = initialiseResolution();
        result.overlayEnabledForRun = false;
        result.overlayMode = SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY;
        result.resolverStatusKey = STATUS_NATIVE_ONLY;
        result.limitation = limitation;
        return result;
    }

    private static Resolution initialiseResolution() {
        Resolution result = new Resolution();
        result.overlayEnabledForRun = false;
        result.overlayMode = SecuritySbsScanStampService.OVERLAY_MODE_NATIVE_ONLY;
        result.registryKey = null;
        result.registryVersionLabel = null;
        result.registryLoadedAt = null;
        result.mappingRevision = null;
        result.resolverStatusKey = STATUS_NATIVE_ONLY;
        result.limitation = null;
        result.controls = new List<ControlDescriptor>();
        result.controlsByMetricKey = new Map<String, ControlDescriptor>();
        result.outcomes = new List<OutcomeDescriptor>();
        result.outcomesByMetricKey = new Map<String, OutcomeDescriptor>();
        result.unresolvedOutcomes = new List<OutcomeDescriptor>();
        result.missingOutcomeMarkers = new List<OutcomeDescriptor>();
        return result;
    }

    private static String normaliseSafeRegistryKey(String value) {
        String text = normaliseSensitiveSafeText(
            value,
            REGISTRY_KEY_MAX_LENGTH
        );
        if (String.isBlank(text) || !containsOnlySafeKeyCharacters(text)) {
            return null;
        }
        return text;
    }

    private static String normaliseSafeControlId(String value) {
        return normaliseSensitiveSafeText(value, CONTROL_ID_MAX_LENGTH);
    }

    private static String normalisePublicRegistryLabel(
        String value,
        Integer maxLength
    ) {
        return normaliseLengthBoundText(value, maxLength);
    }

    private static String normaliseSensitiveSafeText(
        String value,
        Integer maxLength
    ) {
        String text = normaliseLengthBoundText(value, maxLength);
        if (containsForbiddenTextFragment(text)) {
            return null;
        }
        return text;
    }

    private static String normaliseLengthBoundText(
        String value,
        Integer maxLength
    ) {
        if (String.isBlank(value)) {
            return null;
        }

        String text = value
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .trim();
        while (text.contains('  ')) {
            text = text.replace('  ', ' ');
        }

        return maxLength != null &&
            text.length() > maxLength
            ? text.substring(0, maxLength)
            : text;
    }

    private static String normaliseCoverageStatus(String value) {
        String safeValue = normalisePublicRegistryLabel(
            value,
            STAMP_LABEL_MAX_LENGTH
        );
        return ALLOWED_COVERAGE_STATUSES.contains(safeValue) ? safeValue : null;
    }

    private static Integer normalisePositiveInteger(Decimal rawValue) {
        if (
            rawValue == null ||
            rawValue != rawValue.setScale(0) ||
            rawValue <= 0
        ) {
            return null;
        }
        return Integer.valueOf(String.valueOf(rawValue.setScale(0)));
    }

    private static String normaliseOutcomeStatus(String value) {
        String safeValue = normalisePublicRegistryLabel(
            value,
            STAMP_LABEL_MAX_LENGTH
        );
        return ALLOWED_OUTCOME_STATUSES.contains(safeValue)
            ? safeValue
            : STATUS_UNKNOWN_ERROR;
    }

    private static String buildStoredControlKey(
        Security_SBS_Control__c controlRecord
    ) {
        if (controlRecord == null) {
            return null;
        }

        String controlId = normaliseSafeControlId(controlRecord.Control_Key__c);
        if (!String.isBlank(controlId)) {
            return controlId;
        }

        // Duplicates the B.2a writer storage-key derivation so selected-scan
        // reads join the exact MetricKey__c values persisted by the writer.
        return buildHashedControlKey(controlRecord);
    }

    private static String buildHashedControlKey(
        Security_SBS_Control__c controlRecord
    ) {
        String source = firstNonBlank(
            new List<String>{
                controlRecord.Control_Key__c,
                controlRecord.Registry_Control_Key__c,
                String.valueOf(controlRecord.Id)
            }
        );
        if (String.isBlank(source)) {
            return null;
        }

        String hashValue = EncodingUtil.convertToHex(
                Crypto.generateDigest('SHA-256', Blob.valueOf(source))
            )
            .toLowerCase();
        return HASHED_CONTROL_KEY_PREFIX +
            hashValue.substring(0, HASH_HEX_LENGTH);
    }

    private static String firstNonBlank(List<String> values) {
        if (values == null) {
            return null;
        }
        for (String value : values) {
            if (!String.isBlank(value)) {
                return value;
            }
        }
        return null;
    }

    private static Boolean containsForbiddenTextFragment(String value) {
        String lowerValue = value == null ? '' : value.toLowerCase();
        for (String forbiddenFragment : FORBIDDEN_TEXT_FRAGMENTS) {
            if (lowerValue.contains(forbiddenFragment)) {
                return true;
            }
        }
        return false;
    }

    private static Boolean containsOnlySafeKeyCharacters(String value) {
        return !String.isBlank(value) &&
            value.replaceAll('[A-Za-z0-9_.:-]', '') == '';
    }
}
