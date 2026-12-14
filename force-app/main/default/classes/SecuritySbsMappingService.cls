public inherited sharing class SecuritySbsMappingService {
    public static final String MAPPING_STATUS_COPIED = 'Copied Mapping';
    public static final String MAPPING_STATUS_NOT_MAPPED = 'Not Mapped';
    public static final String MAPPING_STATUS_NOT_AVAILABLE = 'Not Available';

    public static final String ALIGNMENT_TYPE_AUTOMATED = 'Automated';
    public static final String ALIGNMENT_TYPE_PARTIAL_EVIDENCE = 'Partial Evidence';
    public static final String ALIGNMENT_TYPE_EXTENDED_CHECK = 'Extended Check';
    public static final String ALIGNMENT_TYPE_NOT_MAPPED = 'Not Mapped';
    public static final String ALIGNMENT_TYPE_NOT_ASSESSED = 'Not assessed';

    public static final String ALIGNMENT_REFERENCE_NOT_MAPPED = 'Not Mapped';
    public static final String ALIGNMENT_REFERENCE_NOT_AVAILABLE = 'Not Available';
    public static final String ALIGNMENT_REFERENCE_EXTENDED_CHECK = 'Extended Check';

    public static final String COVERAGE_STATUS_AUTOMATED = 'Automated';
    public static final String COVERAGE_STATUS_PARTIAL_EVIDENCE = 'Partial Evidence';
    public static final String COVERAGE_STATUS_EXTENDED_CHECK = 'Extended Check';
    public static final String COVERAGE_STATUS_NOT_COVERED = 'Not Covered';

    public static final String EVALUATION_STATUS_NOT_EVALUATED = 'Not Evaluated';
    public static final String EVALUATION_STATUS_NOT_ASSESSED = 'Not assessed';

    public static final String REGISTRY_STATUS_KEY_NO_CURRENT_REGISTRY = 'no_current_registry';
    public static final String REGISTRY_STATUS_KEY_CURRENT = 'current_registry';
    public static final String REGISTRY_STATUS_KEY_SCHEMA_CURRENT = 'schema_current';
    public static final String REGISTRY_STATUS_KEY_CONFLICT = 'registry_conflict';
    public static final String REGISTRY_STATUS_LABEL_NO_CURRENT_REGISTRY = 'No current registry';
    public static final String REGISTRY_STATUS_LABEL_CURRENT = 'Current copied registry';
    public static final String REGISTRY_STATUS_LABEL_SCHEMA_CURRENT = 'Current copied registry';
    public static final String REGISTRY_STATUS_LABEL_CONFLICT = 'Registry selection needs review';
    public static final String REGISTRY_VERSION_LABEL_NOT_AVAILABLE = 'Not available';
    public static final String REGISTRY_VERSION_LABEL_CONFLICT = 'Multiple current registries';
    public static final String REGISTRY_SOURCE_LABEL_NOT_AVAILABLE = 'Not available';
    public static final String REGISTRY_SOURCE_LABEL_CURRENT = 'Local SBS registry';
    public static final String REGISTRY_SOURCE_LABEL_PARSED_STORAGE = 'Parsed SBS registry storage';
    public static final String REGISTRY_LAST_LOADED_LABEL_NOT_AVAILABLE = 'Not available';
    public static final String REGISTRY_LIMITATION_NO_CURRENT_REGISTRY = 'No current SBS registry is available; scanner-family mapping is unavailable and no runtime fallback is used.';
    public static final String REGISTRY_LIMITATION_CURRENT = 'Scanner-family mapping is derived from copied control rows in the current local SBS registry.';
    public static final String REGISTRY_LIMITATION_SCHEMA_CURRENT = 'Scanner-family mapping is derived from copied control rows in the current parsed SBS registry.';
    public static final String REGISTRY_LIMITATION_CONFLICT = 'More than one registry is marked current; scanner-family mapping is unavailable and no registry is selected.';

    // Compatibility aliases for existing controller callers; these values no
    // longer represent or enable a static mapping fallback.
    public static final String REGISTRY_STATUS_KEY_STATIC_FALLBACK = REGISTRY_STATUS_KEY_NO_CURRENT_REGISTRY;
    public static final String REGISTRY_STATUS_LABEL_STATIC_FALLBACK = REGISTRY_STATUS_LABEL_NO_CURRENT_REGISTRY;
    public static final String REGISTRY_SOURCE_LABEL_STATIC_FALLBACK = REGISTRY_SOURCE_LABEL_NOT_AVAILABLE;
    public static final String REGISTRY_LIMITATION_STATIC_FALLBACK = REGISTRY_LIMITATION_NO_CURRENT_REGISTRY;

    private static final Set<String> UNRESOLVED_EVIDENCE_STATES = new Set<String>{
        SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
        SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
        SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
        SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED,
        SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
        SecurityScannerFamilyEvidenceService.STATE_SKIPPED
    };
    private static final Integer MAX_REGISTRY_LABEL_LENGTH = 120;
    private static final String REGISTRY_RECORD_STATUS_CURRENT = 'Current';
    private static final Integer QUERY_LIMIT = 50000;

    @TestVisible
    private static CurrentRegistryResolution currentRegistryResolutionOverrideForTest;

    public class RegistryContext {
        @AuraEnabled
        public Boolean currentRegistryAvailable;
        @AuraEnabled
        public String registryVersion;

        private Map<String, FamilyMappingDefinition> mappingsByFamilyKey;

        public RegistryContext() {
            this(false, null, new Map<String, FamilyMappingDefinition>());
        }

        private RegistryContext(
            Boolean currentRegistryAvailable,
            String registryVersion,
            Map<String, FamilyMappingDefinition> mappingsByFamilyKey
        ) {
            this.currentRegistryAvailable = currentRegistryAvailable == true;
            this.registryVersion = normaliseBlankToNull(registryVersion);
            this.mappingsByFamilyKey = cloneFamilyMappings(mappingsByFamilyKey);
        }
    }

    public class CopiedFamilyResolution {
        public Boolean isValid;
        public Boolean usedLegacyFallback;
        public List<String> orderedFamilyKeys;

        private CopiedFamilyResolution() {
            isValid = true;
            usedLegacyFallback = false;
            orderedFamilyKeys = new List<String>();
        }
    }

    public class CopiedControlMapping {
        public String controlKey;
        public String coverageStatus;
        public List<String> orderedFamilyKeys;

        public CopiedControlMapping(
            String controlKey,
            String coverageStatus,
            List<String> orderedFamilyKeys
        ) {
            this.controlKey = normaliseBlankToNull(controlKey);
            this.coverageStatus = normaliseBlankToNull(coverageStatus);
            this.orderedFamilyKeys = orderedFamilyKeys == null
                ? new List<String>()
                : new List<String>(orderedFamilyKeys);
        }
    }

    public class MappingResult {
        @AuraEnabled
        public String scannerFamilyKey;
        @AuraEnabled
        public String mappingStatus;
        @AuraEnabled
        public String alignmentType;
        @AuraEnabled
        public String alignmentReference;
        @AuraEnabled
        public String coverageStatus;
        @AuraEnabled
        public String evaluationStatus;
        @AuraEnabled
        public String registryVersion;
        @AuraEnabled
        public String limitation;
    }

    public class RegistryStatus {
        public String statusKey;
        public String statusLabel;
        public String versionLabel;
        public String sourceLabel;
        public String limitation;
        public String lastLoadedLabel;
    }

    public class CurrentRegistryResolution {
        public RegistryContext mappingContext;
        public RegistryStatus status;
    }

    private class FamilyMappingDefinition {
        String scannerFamilyKey;
        String coverageStatus;
        List<String> controlReferences = new List<String>();
        Boolean isValid = true;
    }

    public static RegistryContext missingRegistryContext() {
        return new RegistryContext(
            false,
            null,
            new Map<String, FamilyMappingDefinition>()
        );
    }

    public static RegistryContext currentRegistryContext(
        String registryVersion,
        List<CopiedControlMapping> copiedControlMappings
    ) {
        return new RegistryContext(
            true,
            registryVersion,
            buildFamilyMappings(copiedControlMappings)
        );
    }

    public static CurrentRegistryResolution resolveCurrentRegistry() {
        if (
            Test.isRunningTest() &&
            currentRegistryResolutionOverrideForTest != null
        ) {
            return cloneCurrentRegistryResolution(
                currentRegistryResolutionOverrideForTest
            );
        }

        return resolveSchemaBackedCurrentRegistry();
    }

    public static CurrentRegistryResolution unavailableRegistryResolution() {
        CurrentRegistryResolution resolution = new CurrentRegistryResolution();
        resolution.mappingContext = missingRegistryContext();
        resolution.status = buildUnavailableRegistryStatus();
        return resolution;
    }

    @TestVisible
    private static void setCurrentRegistryResolutionForTest(
        String registryVersion,
        List<CopiedControlMapping> copiedControlMappings
    ) {
        currentRegistryResolutionOverrideForTest = buildCurrentRegistryResolution(
            registryVersion,
            copiedControlMappings,
            REGISTRY_SOURCE_LABEL_CURRENT
        );
    }

    @TestVisible
    private static void clearCurrentRegistryResolutionForTest() {
        currentRegistryResolutionOverrideForTest = null;
    }

    public static List<MappingResult> resolveFamilyMappings(
        RegistryContext registryContext
    ) {
        List<MappingResult> results = new List<MappingResult>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            results.add(resolveFamilyMapping(entry.familyKey, registryContext));
        }
        return results;
    }

    public static MappingResult resolveFamilyMapping(
        String scannerFamilyKey,
        RegistryContext registryContext
    ) {
        return resolveFamilyMapping(scannerFamilyKey, null, registryContext);
    }

    public static MappingResult resolveFamilyMapping(
        String scannerFamilyKey,
        String evidenceState,
        RegistryContext registryContext
    ) {
        String normalisedFamilyKey = normaliseKey(scannerFamilyKey);
        MappingResult result;
        if (isExtendedCheckFamily(normalisedFamilyKey)) {
            result = buildExtendedCheckResult(normalisedFamilyKey);
        } else if (!hasCurrentRegistry(registryContext)) {
            result = buildUnavailableRegistryResult(
                normalisedFamilyKey,
                registryContext
            );
        } else {
            FamilyMappingDefinition definition = registryContext.mappingsByFamilyKey.get(
                normalisedFamilyKey
            );
            result = definition == null ||
                definition.isValid != true
                ? buildNotMappedResult(normalisedFamilyKey, registryContext)
                : buildMappedResult(definition, registryContext);
        }

        if (isUnresolvedEvidenceState(evidenceState)) {
            result.evaluationStatus = EVALUATION_STATUS_NOT_ASSESSED;
            result.limitation =
                result.limitation +
                ' Structured scanner-family evidence is unresolved; the family is not assessed.';
        }
        return result;
    }

    public static MappingResult resolveMetricFamilyMapping(
        String metricKey,
        RegistryContext registryContext
    ) {
        String familyKey = findFamilyKeyForMetric(metricKey);
        return resolveFamilyMapping(familyKey, registryContext);
    }

    private static MappingResult buildMappedResult(
        FamilyMappingDefinition definition,
        RegistryContext registryContext
    ) {
        MappingResult result = initialiseResult(definition.scannerFamilyKey);
        result.mappingStatus = MAPPING_STATUS_COPIED;
        result.alignmentType = definition.coverageStatus;
        result.alignmentReference = String.join(
            definition.controlReferences,
            '; '
        );
        result.coverageStatus = definition.coverageStatus;
        result.evaluationStatus = EVALUATION_STATUS_NOT_EVALUATED;
        result.registryVersion = registryContext.registryVersion;
        result.limitation = 'Mapping is derived from copied control rows in the selected registry. A count alone is not ownership, governance, criticality or policy evidence.';
        return result;
    }

    private static MappingResult buildUnavailableRegistryResult(
        String scannerFamilyKey,
        RegistryContext registryContext
    ) {
        MappingResult result = initialiseResult(scannerFamilyKey);
        result.mappingStatus = MAPPING_STATUS_NOT_AVAILABLE;
        result.alignmentType = ALIGNMENT_TYPE_NOT_ASSESSED;
        result.alignmentReference = ALIGNMENT_REFERENCE_NOT_AVAILABLE;
        result.coverageStatus = COVERAGE_STATUS_NOT_COVERED;
        result.evaluationStatus = EVALUATION_STATUS_NOT_ASSESSED;
        result.registryVersion = registryContext == null
            ? null
            : registryContext.registryVersion;
        result.limitation = 'Copied SBS mapping is unavailable; no runtime catalogue or static fallback is used.';
        return result;
    }

    private static MappingResult buildExtendedCheckResult(
        String scannerFamilyKey
    ) {
        MappingResult result = initialiseResult(scannerFamilyKey);
        result.mappingStatus = MAPPING_STATUS_NOT_MAPPED;
        result.alignmentType = ALIGNMENT_TYPE_EXTENDED_CHECK;
        result.alignmentReference = ALIGNMENT_REFERENCE_EXTENDED_CHECK;
        result.coverageStatus = COVERAGE_STATUS_EXTENDED_CHECK;
        result.evaluationStatus = EVALUATION_STATUS_NOT_EVALUATED;
        result.registryVersion = null;
        result.limitation = 'Observatory-only extended visibility is advisory and is not an official SBS mapping.';
        return result;
    }

    private static MappingResult buildNotMappedResult(
        String scannerFamilyKey,
        RegistryContext registryContext
    ) {
        MappingResult result = initialiseResult(scannerFamilyKey);
        result.mappingStatus = MAPPING_STATUS_NOT_MAPPED;
        result.alignmentType = ALIGNMENT_TYPE_NOT_MAPPED;
        result.alignmentReference = ALIGNMENT_REFERENCE_NOT_MAPPED;
        result.coverageStatus = COVERAGE_STATUS_NOT_COVERED;
        result.evaluationStatus = EVALUATION_STATUS_NOT_EVALUATED;
        result.registryVersion = registryContext == null
            ? null
            : registryContext.registryVersion;
        result.limitation = 'No valid copied control-row mapping exists for this scanner family in the selected registry.';
        return result;
    }

    private static CurrentRegistryResolution buildCurrentRegistryResolution(
        String registryVersion,
        List<CopiedControlMapping> copiedControlMappings,
        String sourceLabel
    ) {
        String safeVersionLabel = sanitiseRegistryLabel(registryVersion, null);
        if (String.isBlank(safeVersionLabel)) {
            return unavailableRegistryResolution();
        }

        CurrentRegistryResolution resolution = new CurrentRegistryResolution();
        resolution.mappingContext = currentRegistryContext(
            safeVersionLabel,
            copiedControlMappings
        );
        resolution.status = buildCurrentRegistryStatus(
            safeVersionLabel,
            sourceLabel
        );
        return resolution;
    }

    private static CurrentRegistryResolution resolveSchemaBackedCurrentRegistry() {
        try {
            List<Security_SBS_Registry__c> candidates = [
                SELECT
                    Id,
                    Registry_Key__c,
                    Version_Label__c,
                    Source_Label__c,
                    Status__c,
                    Is_Current__c,
                    Loaded_At__c,
                    Control_Count__c
                FROM Security_SBS_Registry__c
                WHERE
                    Is_Current__c = TRUE
                    AND Status__c = :REGISTRY_RECORD_STATUS_CURRENT
                WITH USER_MODE
                LIMIT 2
            ];

            if (candidates.isEmpty()) {
                return unavailableRegistryResolution();
            }

            if (candidates.size() > 1) {
                return buildRegistryConflictResolution();
            }

            return buildSchemaCurrentRegistryResolution(candidates[0]);
        } catch (Exception ex) {
            return unavailableRegistryResolution();
        }
    }

    private static CurrentRegistryResolution buildSchemaCurrentRegistryResolution(
        Security_SBS_Registry__c registryRecord
    ) {
        List<CopiedControlMapping> copiedControlMappings = new List<CopiedControlMapping>();
        for (Security_SBS_Control__c controlRecord : [
            SELECT
                Control_Key__c,
                Coverage_Status__c,
                Scanner_Family_Key__c,
                Scanner_Family_Keys__c,
                Display_Order__c
            FROM Security_SBS_Control__c
            WHERE Registry__c = :registryRecord.Id AND Is_Active__c = TRUE
            WITH USER_MODE
            ORDER BY
                Display_Order__c ASC NULLS LAST,
                Control_Key__c ASC NULLS LAST
            LIMIT :QUERY_LIMIT
        ]) {
            CopiedFamilyResolution familyResolution = resolveCopiedFamilyKeys(
                controlRecord.Scanner_Family_Keys__c,
                controlRecord.Scanner_Family_Key__c
            );
            if (familyResolution.isValid != true) {
                continue;
            }
            copiedControlMappings.add(
                new CopiedControlMapping(
                    controlRecord.Control_Key__c,
                    controlRecord.Coverage_Status__c,
                    familyResolution.orderedFamilyKeys
                )
            );
        }

        CurrentRegistryResolution resolution = new CurrentRegistryResolution();
        resolution.mappingContext = currentRegistryContext(
            registryRecord.Version_Label__c,
            copiedControlMappings
        );
        resolution.status = buildSchemaCurrentRegistryStatus(registryRecord);
        return resolution;
    }

    private static CurrentRegistryResolution buildRegistryConflictResolution() {
        CurrentRegistryResolution resolution = new CurrentRegistryResolution();
        resolution.mappingContext = missingRegistryContext();
        resolution.status = buildRegistryConflictStatus();
        return resolution;
    }

    private static CurrentRegistryResolution cloneCurrentRegistryResolution(
        CurrentRegistryResolution resolution
    ) {
        if (resolution == null) {
            return unavailableRegistryResolution();
        }

        CurrentRegistryResolution clone = new CurrentRegistryResolution();
        clone.mappingContext = cloneRegistryContext(resolution.mappingContext);
        clone.status = cloneRegistryStatus(resolution.status);
        return clone;
    }

    private static RegistryContext cloneRegistryContext(
        RegistryContext registryContext
    ) {
        if (registryContext == null || !hasCurrentRegistry(registryContext)) {
            return missingRegistryContext();
        }

        return new RegistryContext(
            true,
            registryContext.registryVersion,
            registryContext.mappingsByFamilyKey
        );
    }

    private static RegistryStatus cloneRegistryStatus(RegistryStatus status) {
        if (status == null || String.isBlank(status.statusKey)) {
            return buildUnavailableRegistryStatus();
        }

        RegistryStatus clone = new RegistryStatus();
        clone.statusKey = sanitiseRegistryLabel(
            status.statusKey,
            REGISTRY_STATUS_KEY_NO_CURRENT_REGISTRY
        );
        clone.statusLabel = sanitiseRegistryLabel(
            status.statusLabel,
            REGISTRY_STATUS_LABEL_NO_CURRENT_REGISTRY
        );
        clone.versionLabel = sanitiseRegistryLabel(
            status.versionLabel,
            REGISTRY_VERSION_LABEL_NOT_AVAILABLE
        );
        clone.sourceLabel = sanitiseRegistryLabel(
            status.sourceLabel,
            REGISTRY_SOURCE_LABEL_NOT_AVAILABLE
        );
        clone.limitation = sanitiseRegistryLabel(
            status.limitation,
            REGISTRY_LIMITATION_NO_CURRENT_REGISTRY
        );
        clone.lastLoadedLabel = sanitiseRegistryLabel(
            status.lastLoadedLabel,
            REGISTRY_LAST_LOADED_LABEL_NOT_AVAILABLE
        );
        return clone;
    }

    private static RegistryStatus buildUnavailableRegistryStatus() {
        RegistryStatus status = new RegistryStatus();
        status.statusKey = REGISTRY_STATUS_KEY_NO_CURRENT_REGISTRY;
        status.statusLabel = REGISTRY_STATUS_LABEL_NO_CURRENT_REGISTRY;
        status.versionLabel = REGISTRY_VERSION_LABEL_NOT_AVAILABLE;
        status.sourceLabel = REGISTRY_SOURCE_LABEL_NOT_AVAILABLE;
        status.limitation = REGISTRY_LIMITATION_NO_CURRENT_REGISTRY;
        status.lastLoadedLabel = REGISTRY_LAST_LOADED_LABEL_NOT_AVAILABLE;
        return status;
    }

    private static RegistryStatus buildCurrentRegistryStatus(
        String registryVersion,
        String sourceLabel
    ) {
        RegistryStatus status = new RegistryStatus();
        status.statusKey = REGISTRY_STATUS_KEY_CURRENT;
        status.statusLabel = REGISTRY_STATUS_LABEL_CURRENT;
        status.versionLabel = sanitiseRegistryLabel(
            registryVersion,
            REGISTRY_VERSION_LABEL_NOT_AVAILABLE
        );
        status.sourceLabel = sanitiseRegistryLabel(
            sourceLabel,
            REGISTRY_SOURCE_LABEL_CURRENT
        );
        status.limitation = REGISTRY_LIMITATION_CURRENT;
        status.lastLoadedLabel = REGISTRY_LAST_LOADED_LABEL_NOT_AVAILABLE;
        return status;
    }

    private static RegistryStatus buildSchemaCurrentRegistryStatus(
        Security_SBS_Registry__c registryRecord
    ) {
        RegistryStatus status = new RegistryStatus();
        status.statusKey = REGISTRY_STATUS_KEY_SCHEMA_CURRENT;
        status.statusLabel = REGISTRY_STATUS_LABEL_SCHEMA_CURRENT;
        status.versionLabel = sanitiseRegistryLabel(
            registryRecord.Version_Label__c,
            REGISTRY_VERSION_LABEL_NOT_AVAILABLE
        );
        status.sourceLabel = sanitiseRegistryLabel(
            registryRecord.Source_Label__c,
            REGISTRY_SOURCE_LABEL_PARSED_STORAGE
        );
        status.limitation = REGISTRY_LIMITATION_SCHEMA_CURRENT;
        status.lastLoadedLabel = formatRegistryLoadedAt(
            registryRecord.Loaded_At__c
        );
        return status;
    }

    private static RegistryStatus buildRegistryConflictStatus() {
        RegistryStatus status = new RegistryStatus();
        status.statusKey = REGISTRY_STATUS_KEY_CONFLICT;
        status.statusLabel = REGISTRY_STATUS_LABEL_CONFLICT;
        status.versionLabel = REGISTRY_VERSION_LABEL_CONFLICT;
        status.sourceLabel = REGISTRY_SOURCE_LABEL_PARSED_STORAGE;
        status.limitation = REGISTRY_LIMITATION_CONFLICT;
        status.lastLoadedLabel = REGISTRY_LAST_LOADED_LABEL_NOT_AVAILABLE;
        return status;
    }

    private static MappingResult initialiseResult(String scannerFamilyKey) {
        MappingResult result = new MappingResult();
        result.scannerFamilyKey = scannerFamilyKey;
        return result;
    }

    public static CopiedFamilyResolution resolveCopiedFamilyKeys(
        String pluralFamilyKeys,
        String singularFamilyKey
    ) {
        CopiedFamilyResolution result = new CopiedFamilyResolution();
        String safePlural = normaliseBlankToNull(pluralFamilyKeys);
        String safeSingular = normaliseKey(singularFamilyKey);
        Set<String> knownFamilyKeys = knownScannerFamilyKeys();

        if (safePlural == null) {
            if (safeSingular == null) {
                return result;
            }
            if (!knownFamilyKeys.contains(safeSingular)) {
                result.isValid = false;
                return result;
            }
            result.usedLegacyFallback = true;
            result.orderedFamilyKeys.add(safeSingular);
            return result;
        }

        if (
            safePlural.startsWith(';') ||
            safePlural.endsWith(';') ||
            safePlural.contains(';;')
        ) {
            result.isValid = false;
            return result;
        }

        Set<String> seenFamilyKeys = new Set<String>();
        for (String rawFamilyKey : safePlural.split(';')) {
            String familyKey = normaliseKey(rawFamilyKey);
            if (
                familyKey == null ||
                !knownFamilyKeys.contains(familyKey) ||
                seenFamilyKeys.contains(familyKey)
            ) {
                result.isValid = false;
                result.orderedFamilyKeys.clear();
                return result;
            }
            seenFamilyKeys.add(familyKey);
            result.orderedFamilyKeys.add(familyKey);
        }

        if (
            result.orderedFamilyKeys.isEmpty() ||
            (safeSingular != null &&
            safeSingular != result.orderedFamilyKeys[0])
        ) {
            result.isValid = false;
            result.orderedFamilyKeys.clear();
        }
        return result;
    }

    public static String displayCopiedFamilyKeys(
        CopiedFamilyResolution resolution,
        String fallback
    ) {
        return resolution != null &&
            resolution.isValid == true &&
            resolution.orderedFamilyKeys != null &&
            !resolution.orderedFamilyKeys.isEmpty()
            ? String.join(resolution.orderedFamilyKeys, '; ')
            : fallback;
    }

    private static Map<String, FamilyMappingDefinition> buildFamilyMappings(
        List<CopiedControlMapping> copiedControlMappings
    ) {
        Map<String, FamilyMappingDefinition> mappingsByFamilyKey = new Map<String, FamilyMappingDefinition>();
        if (copiedControlMappings == null) {
            return mappingsByFamilyKey;
        }

        for (CopiedControlMapping copiedMapping : copiedControlMappings) {
            String controlReference = copiedMapping == null
                ? null
                : normaliseBlankToNull(copiedMapping.controlKey);
            String coverageStatus = copiedMapping == null
                ? null
                : normaliseMappedCoverageStatus(copiedMapping.coverageStatus);
            if (
                controlReference == null ||
                coverageStatus == null ||
                copiedMapping.orderedFamilyKeys == null ||
                copiedMapping.orderedFamilyKeys.isEmpty()
            ) {
                continue;
            }

            Set<String> seenRowFamilies = new Set<String>();
            for (String rawFamilyKey : copiedMapping.orderedFamilyKeys) {
                String familyKey = normaliseKey(rawFamilyKey);
                if (
                    familyKey == null ||
                    !knownScannerFamilyKeys().contains(familyKey) ||
                    seenRowFamilies.contains(familyKey)
                ) {
                    continue;
                }
                seenRowFamilies.add(familyKey);

                if (!mappingsByFamilyKey.containsKey(familyKey)) {
                    FamilyMappingDefinition definition = new FamilyMappingDefinition();
                    definition.scannerFamilyKey = familyKey;
                    definition.coverageStatus = coverageStatus;
                    mappingsByFamilyKey.put(familyKey, definition);
                }

                FamilyMappingDefinition definition = mappingsByFamilyKey.get(
                    familyKey
                );
                if (definition.coverageStatus != coverageStatus) {
                    definition.isValid = false;
                    continue;
                }
                if (!definition.controlReferences.contains(controlReference)) {
                    definition.controlReferences.add(controlReference);
                }
            }
        }
        return mappingsByFamilyKey;
    }

    private static String normaliseMappedCoverageStatus(String value) {
        String key = normaliseKey(value);
        if (key == 'automated') {
            return COVERAGE_STATUS_AUTOMATED;
        }
        if (key == 'partial_evidence') {
            return COVERAGE_STATUS_PARTIAL_EVIDENCE;
        }
        if (key == 'extended_check') {
            return COVERAGE_STATUS_EXTENDED_CHECK;
        }
        return null;
    }

    private static Boolean isExtendedCheckFamily(String familyKey) {
        return new Set<String>{
                'live_posture',
                'automated_freeze_audit',
                'retained_scan_comparison'
            }
            .contains(familyKey);
    }

    private static Set<String> knownScannerFamilyKeys() {
        Set<String> familyKeys = new Set<String>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            if (entry != null && !String.isBlank(entry.familyKey)) {
                familyKeys.add(normaliseKey(entry.familyKey));
            }
        }
        return familyKeys;
    }

    private static Boolean hasCurrentRegistry(RegistryContext registryContext) {
        return registryContext != null &&
            registryContext.currentRegistryAvailable == true &&
            !String.isBlank(registryContext.registryVersion) &&
            registryContext.mappingsByFamilyKey != null;
    }

    private static String sanitiseRegistryLabel(String value, String fallback) {
        String text = normaliseBlankToNull(value);
        if (text == null) {
            return fallback;
        }

        text = text.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ');
        while (text.contains('  ')) {
            text = text.replace('  ', ' ');
        }

        return text.length() > MAX_REGISTRY_LABEL_LENGTH
            ? text.substring(0, MAX_REGISTRY_LABEL_LENGTH)
            : text;
    }

    private static String formatRegistryLoadedAt(Datetime loadedAt) {
        if (loadedAt == null) {
            return REGISTRY_LAST_LOADED_LABEL_NOT_AVAILABLE;
        }

        return loadedAt.formatGmt('yyyy-MM-dd HH:mm:ss\'Z\'');
    }

    private static String findFamilyKeyForMetric(String metricKey) {
        String normalisedMetricKey = normaliseKey(metricKey);
        if (normalisedMetricKey == null) {
            return null;
        }

        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            if (
                entry.expectedMetricKeys.contains(normalisedMetricKey) ||
                entry.optionalMetricKeys.contains(normalisedMetricKey)
            ) {
                return entry.familyKey;
            }
        }
        return null;
    }

    private static Boolean isUnresolvedEvidenceState(String evidenceState) {
        return UNRESOLVED_EVIDENCE_STATES.contains(normaliseKey(evidenceState));
    }

    private static String normaliseKey(String value) {
        if (String.isBlank(value)) {
            return null;
        }
        return value.trim().toLowerCase().replace('-', '_').replace(' ', '_');
    }

    private static String normaliseBlankToNull(String value) {
        return String.isBlank(value) ? null : value.trim();
    }

    private static Map<String, FamilyMappingDefinition> cloneFamilyMappings(
        Map<String, FamilyMappingDefinition> source
    ) {
        Map<String, FamilyMappingDefinition> clones = new Map<String, FamilyMappingDefinition>();
        if (source == null) {
            return clones;
        }
        for (String familyKey : source.keySet()) {
            FamilyMappingDefinition sourceDefinition = source.get(familyKey);
            if (sourceDefinition == null) {
                continue;
            }
            FamilyMappingDefinition clone = new FamilyMappingDefinition();
            clone.scannerFamilyKey = sourceDefinition.scannerFamilyKey;
            clone.coverageStatus = sourceDefinition.coverageStatus;
            clone.controlReferences = sourceDefinition.controlReferences == null
                ? new List<String>()
                : new List<String>(sourceDefinition.controlReferences);
            clone.isValid = sourceDefinition.isValid;
            clones.put(familyKey, clone);
        }
        return clones;
    }
}
