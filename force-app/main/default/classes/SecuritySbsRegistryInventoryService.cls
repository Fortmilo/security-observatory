public inherited sharing class SecuritySbsRegistryInventoryService {
    public static final String STATUS_KEY_NO_CURRENT_REGISTRY = 'no_current_registry';
    public static final String STATUS_KEY_REGISTRY_CONFLICT = 'registry_conflict';
    public static final String STATUS_KEY_CONTROLS_AVAILABLE = 'controls_available';
    public static final String STATUS_KEY_CONTROLS_EMPTY = 'controls_empty';
    public static final String STATUS_KEY_CONTROLS_UNAVAILABLE = 'controls_unavailable';

    public static final String COVERAGE_STATUS_AUTOMATED = 'Automated';
    public static final String COVERAGE_STATUS_PARTIAL_EVIDENCE = 'Partial Evidence';
    public static final String COVERAGE_STATUS_MANUAL_REQUIRED = 'Manual Required';
    public static final String COVERAGE_STATUS_NOT_COVERED = 'Not Covered';
    public static final String COVERAGE_STATUS_EXTENDED_CHECK = 'Extended Check';
    public static final String COVERAGE_STATUS_NOT_EVALUATED = 'Not Evaluated';

    private static final String REGISTRY_RECORD_STATUS_CURRENT = 'Current';
    private static final String LABEL_NOT_AVAILABLE = 'Not available';
    private static final String SCANNER_FAMILY_NOT_MAPPED = 'Not mapped';
    private static final String SOURCE_LABEL_PARSED_STORAGE = 'Parsed SBS registry storage';
    private static final Integer DEFAULT_ROW_LIMIT = 200;
    private static final Integer MAX_ROW_LIMIT = 500;
    private static final Integer MAX_SAFE_LABEL_LENGTH = 255;

    private static final Set<String> ALLOWED_COVERAGE_STATUSES = new Set<String>{
        COVERAGE_STATUS_AUTOMATED,
        COVERAGE_STATUS_PARTIAL_EVIDENCE,
        COVERAGE_STATUS_MANUAL_REQUIRED,
        COVERAGE_STATUS_NOT_COVERED,
        COVERAGE_STATUS_EXTENDED_CHECK,
        COVERAGE_STATUS_NOT_EVALUATED
    };

    @TestVisible
    private static Boolean forceSelectorFailureForTest = false;

    private class ForcedSelectorException extends Exception {
    }

    public class InventoryResult {
        @AuraEnabled
        public String statusKey;
        @AuraEnabled
        public String statusLabel;
        @AuraEnabled
        public String registryKey;
        @AuraEnabled
        public String versionLabel;
        @AuraEnabled
        public String sourceLabel;
        @AuraEnabled
        public Integer mappingRevision;
        @AuraEnabled
        public Integer controlCount;
        @AuraEnabled
        public Integer returnedRowCount;
        @AuraEnabled
        public Integer mappingRecordCount;
        @AuraEnabled
        public String limitation;
        @AuraEnabled
        public List<ControlInventoryRow> rows;
    }

    public class ControlInventoryRow {
        @AuraEnabled
        public String controlKey;
        @AuraEnabled
        public String controlTitle;
        @AuraEnabled
        public String domainLabel;
        @AuraEnabled
        public String categoryLabel;
        @AuraEnabled
        public String coverageStatus;
        @AuraEnabled
        public String scannerFamilyKey;
        @AuraEnabled
        public Integer displayOrder;
    }

    public static InventoryResult selectCurrentControlInventory(
        Integer rowLimit
    ) {
        try {
            if (Test.isRunningTest() && forceSelectorFailureForTest == true) {
                throw new ForcedSelectorException('Forced safe fallback');
            }

            Integer effectiveLimit = effectiveRowLimit(rowLimit);
            List<Security_SBS_Registry__c> candidates = [
                SELECT
                    Id,
                    Registry_Key__c,
                    Version_Label__c,
                    Source_Label__c,
                    Status__c,
                    Is_Current__c,
                    Loaded_At__c,
                    Control_Count__c,
                    Mapping_Revision__c
                FROM Security_SBS_Registry__c
                WHERE
                    Is_Current__c = TRUE
                    AND Status__c = :REGISTRY_RECORD_STATUS_CURRENT
                WITH USER_MODE
                LIMIT 2
            ];

            if (candidates.isEmpty()) {
                return buildEmptyResult(
                    STATUS_KEY_NO_CURRENT_REGISTRY,
                    'No current registry',
                    'No current SBS registry is available; parsed control inventory is not returned.'
                );
            }

            if (candidates.size() > 1) {
                return buildEmptyResult(
                    STATUS_KEY_REGISTRY_CONFLICT,
                    'Registry selection needs review',
                    'More than one SBS registry is marked current; parsed control inventory is not returned.'
                );
            }

            return selectCurrentControls(candidates[0], effectiveLimit);
        } catch (Exception ex) {
            return buildEmptyResult(
                STATUS_KEY_CONTROLS_UNAVAILABLE,
                'Control inventory unavailable',
                'Parsed control inventory is unavailable; no internal error detail is returned.'
            );
        }
    }

    @TestVisible
    private static void setForceSelectorFailureForTest(Boolean forceFailure) {
        forceSelectorFailureForTest = forceFailure == true;
    }

    private static InventoryResult selectCurrentControls(
        Security_SBS_Registry__c registryRecord,
        Integer effectiveLimit
    ) {
        List<Security_SBS_Control__c> controlRecords = [
            SELECT
                Control_Key__c,
                Control_Title__c,
                Domain_Label__c,
                Category_Label__c,
                Coverage_Status__c,
                Scanner_Family_Key__c,
                Scanner_Family_Keys__c,
                Display_Order__c
            FROM Security_SBS_Control__c
            WHERE Registry__c = :registryRecord.Id AND Is_Active__c = TRUE
            WITH USER_MODE
            ORDER BY
                Display_Order__c ASC NULLS LAST,
                Domain_Label__c ASC NULLS LAST,
                Category_Label__c ASC NULLS LAST,
                Control_Key__c ASC NULLS LAST
            LIMIT :effectiveLimit
        ];

        List<ControlInventoryRow> rows = new List<ControlInventoryRow>();
        Integer mappingRecordCount = 0;
        for (Security_SBS_Control__c controlRecord : controlRecords) {
            rows.add(buildRow(controlRecord));
            mappingRecordCount += mappingRecordContribution(controlRecord);
        }

        InventoryResult result = buildRegistryResult(registryRecord);
        result.rows = rows;
        result.returnedRowCount = rows.size();
        result.mappingRecordCount = mappingRecordCount;
        result.controlCount = normaliseCount(
            registryRecord.Control_Count__c,
            rows.size()
        );

        if (rows.isEmpty()) {
            result.statusKey = STATUS_KEY_CONTROLS_EMPTY;
            result.statusLabel = 'No active controls';
            result.limitation = 'A current SBS registry header exists, but no active parsed controls are available.';
        } else {
            result.statusKey = STATUS_KEY_CONTROLS_AVAILABLE;
            result.statusLabel = 'Current controls available';
            result.limitation = 'Active parsed SBS controls are available for selector consumers; dashboard rendering is not wired in this slice.';
        }

        return result;
    }

    private static InventoryResult buildRegistryResult(
        Security_SBS_Registry__c registryRecord
    ) {
        InventoryResult result = new InventoryResult();
        result.registryKey = sanitiseLabel(
            registryRecord.Registry_Key__c,
            LABEL_NOT_AVAILABLE
        );
        result.versionLabel = sanitiseLabel(
            registryRecord.Version_Label__c,
            LABEL_NOT_AVAILABLE
        );
        result.sourceLabel = sanitiseLabel(
            registryRecord.Source_Label__c,
            SOURCE_LABEL_PARSED_STORAGE
        );
        result.mappingRevision = normalisePositiveInteger(
            registryRecord.Mapping_Revision__c
        );
        result.controlCount = 0;
        result.returnedRowCount = 0;
        result.mappingRecordCount = 0;
        result.rows = new List<ControlInventoryRow>();
        return result;
    }

    private static InventoryResult buildEmptyResult(
        String statusKey,
        String statusLabel,
        String limitation
    ) {
        InventoryResult result = new InventoryResult();
        result.statusKey = statusKey;
        result.statusLabel = statusLabel;
        result.registryKey = LABEL_NOT_AVAILABLE;
        result.versionLabel = LABEL_NOT_AVAILABLE;
        result.sourceLabel = SOURCE_LABEL_PARSED_STORAGE;
        result.controlCount = 0;
        result.returnedRowCount = 0;
        result.mappingRevision = null;
        result.mappingRecordCount = 0;
        result.limitation = limitation;
        result.rows = new List<ControlInventoryRow>();
        return result;
    }

    private static ControlInventoryRow buildRow(
        Security_SBS_Control__c controlRecord
    ) {
        ControlInventoryRow row = new ControlInventoryRow();
        row.controlKey = sanitiseLabel(
            controlRecord.Control_Key__c,
            LABEL_NOT_AVAILABLE
        );
        row.controlTitle = sanitiseLabel(
            controlRecord.Control_Title__c,
            LABEL_NOT_AVAILABLE
        );
        row.domainLabel = sanitiseLabel(
            controlRecord.Domain_Label__c,
            LABEL_NOT_AVAILABLE
        );
        row.categoryLabel = sanitiseLabel(
            controlRecord.Category_Label__c,
            LABEL_NOT_AVAILABLE
        );
        row.coverageStatus = normaliseCoverageStatus(
            controlRecord.Coverage_Status__c
        );
        SecuritySbsMappingService.CopiedFamilyResolution familyResolution = SecuritySbsMappingService.resolveCopiedFamilyKeys(
            controlRecord.Scanner_Family_Keys__c,
            controlRecord.Scanner_Family_Key__c
        );
        row.scannerFamilyKey = sanitiseLabel(
            SecuritySbsMappingService.displayCopiedFamilyKeys(
                familyResolution,
                SCANNER_FAMILY_NOT_MAPPED
            ),
            SCANNER_FAMILY_NOT_MAPPED
        );
        row.displayOrder = normaliseInteger(controlRecord.Display_Order__c);
        return row;
    }

    private static Integer mappingRecordContribution(
        Security_SBS_Control__c controlRecord
    ) {
        if (controlRecord == null) {
            return 0;
        }

        String coverageStatus = normaliseCoverageStatus(
            controlRecord.Coverage_Status__c
        );
        SecuritySbsMappingService.CopiedFamilyResolution familyResolution = SecuritySbsMappingService.resolveCopiedFamilyKeys(
            controlRecord.Scanner_Family_Keys__c,
            controlRecord.Scanner_Family_Key__c
        );
        if (
            requiresScannerFamilyMapping(coverageStatus) &&
            familyResolution.isValid == true &&
            familyResolution.orderedFamilyKeys != null &&
            !familyResolution.orderedFamilyKeys.isEmpty()
        ) {
            return familyResolution.orderedFamilyKeys.size();
        }

        return requiresScannerFamilyMapping(coverageStatus) ? 0 : 1;
    }

    private static Boolean requiresScannerFamilyMapping(String coverageStatus) {
        return coverageStatus == COVERAGE_STATUS_AUTOMATED ||
            coverageStatus == COVERAGE_STATUS_PARTIAL_EVIDENCE ||
            coverageStatus == COVERAGE_STATUS_EXTENDED_CHECK;
    }

    @TestVisible
    private static Integer effectiveRowLimit(Integer rowLimit) {
        if (rowLimit == null || rowLimit <= 0) {
            return DEFAULT_ROW_LIMIT;
        }

        return rowLimit > MAX_ROW_LIMIT ? MAX_ROW_LIMIT : rowLimit;
    }

    @TestVisible
    private static String normaliseCoverageStatus(String coverageStatus) {
        String safeStatus = sanitiseLabel(
            coverageStatus,
            COVERAGE_STATUS_NOT_EVALUATED
        );
        return ALLOWED_COVERAGE_STATUSES.contains(safeStatus)
            ? safeStatus
            : COVERAGE_STATUS_NOT_EVALUATED;
    }

    private static Integer normaliseCount(Decimal value, Integer fallback) {
        if (value == null || value < 0) {
            return fallback == null || fallback < 0 ? 0 : fallback;
        }

        return value.intValue();
    }

    private static Integer normaliseInteger(Decimal value) {
        return value == null ? null : value.intValue();
    }

    private static Integer normalisePositiveInteger(Decimal value) {
        if (value == null || value != value.setScale(0) || value <= 0) {
            return null;
        }
        return Integer.valueOf(String.valueOf(value.setScale(0)));
    }

    private static String sanitiseLabel(String value, String fallback) {
        String text = normaliseBlankToNull(value);
        if (text == null) {
            return fallback;
        }

        text = text.replace('\r', ' ').replace('\n', ' ').replace('\t', ' ');
        while (text.contains('  ')) {
            text = text.replace('  ', ' ');
        }

        return text.length() > MAX_SAFE_LABEL_LENGTH
            ? text.substring(0, MAX_SAFE_LABEL_LENGTH)
            : text;
    }

    private static String normaliseBlankToNull(String value) {
        return String.isBlank(value) ? null : value.trim();
    }
}
