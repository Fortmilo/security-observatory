public inherited sharing class SecuritySbsMappingCatalogueReaderService {
    public static final String STATE_ABSENT = 'ABSENT';
    public static final String STATE_VALID = 'VALID';
    public static final String STATE_INVALID = 'INVALID';

    public static final String INVALID_CODE = 'SBS_MAPPING_CATALOGUE_INVALID';
    public static final String INVALID_MESSAGE = 'SBS mapping catalogue validation failed.';

    private static final String COVERAGE_AUTOMATED = 'Automated';
    private static final String COVERAGE_PARTIAL_EVIDENCE = 'Partial Evidence';
    private static final String COVERAGE_MANUAL_REQUIRED = 'Manual Required';
    private static final String COVERAGE_EXTENDED_CHECK = 'Extended Check';
    private static final String COVERAGE_NOT_COVERED = 'Not Covered';

    private static final String APPROVED_M1_VERSION = 'v0.4.0';
    private static final Integer APPROVED_M1_REVISION = 1;
    private static final Integer APPROVED_M1_CONTROL_COUNT = 45;
    private static final Integer APPROVED_M1_RECORD_COUNT = 47;
    private static final Integer APPROVED_M1_FAMILY_RECORD_COUNT = 12;
    private static final Integer APPROVED_M1_PARTIAL_EVIDENCE_COUNT = 10;
    private static final Integer APPROVED_M1_MANUAL_REQUIRED_COUNT = 17;
    private static final Integer APPROVED_M1_NOT_COVERED_COUNT = 18;

    private static final Integer VERSION_LABEL_MAX_LENGTH = 40;
    private static final Integer CONTROL_ID_MAX_LENGTH = 120;
    private static final Integer FAMILY_KEY_MAX_LENGTH = 80;
    private static final Integer LIMITATION_CODE_MAX_LENGTH = 40;
    private static final Integer CATALOGUE_ROW_SAFE_LIMIT = 5000;
    private static final Integer CATALOGUE_ROW_QUERY_LIMIT = 5001;
    private static final String LIMITATION_CODE_PATTERN = '^[A-Z][A-Z0-9_]{0,39}$';
    private static final Pattern LIMITATION_CODE_REGEX = Pattern.compile(
        LIMITATION_CODE_PATTERN
    );
    private static final String BLANK_VALUE_KEY = '';

    private static final Set<String> ALLOWED_COVERAGE_TYPES = new Set<String>{
        COVERAGE_AUTOMATED,
        COVERAGE_PARTIAL_EVIDENCE,
        COVERAGE_MANUAL_REQUIRED,
        COVERAGE_EXTENDED_CHECK,
        COVERAGE_NOT_COVERED
    };

    public class CatalogueReadResult {
        private String stateValue;
        private Integer revisionValue;
        private List<ControlMapping> mappingValues;
        private String codeValue;
        private String messageValue;

        private CatalogueReadResult(
            String stateValue,
            Integer revisionValue,
            List<ControlMapping> mappingValues,
            String codeValue,
            String messageValue
        ) {
            this.stateValue = stateValue;
            this.revisionValue = revisionValue;
            this.mappingValues = cloneMappings(mappingValues);
            this.codeValue = codeValue;
            this.messageValue = messageValue;
        }

        public String getState() {
            return stateValue;
        }

        public Integer getRevision() {
            return revisionValue;
        }

        public List<ControlMapping> getMappings() {
            return cloneMappings(mappingValues);
        }

        public String getCode() {
            return codeValue;
        }

        public String getMessage() {
            return messageValue;
        }
    }

    public class ControlMapping {
        private String controlIdValue;
        private String coverageTypeValue;
        private List<String> familyKeyValues;
        private String limitationCodeValue;

        private ControlMapping(
            String controlIdValue,
            String coverageTypeValue,
            List<String> familyKeyValues,
            String limitationCodeValue
        ) {
            this.controlIdValue = controlIdValue;
            this.coverageTypeValue = coverageTypeValue;
            this.familyKeyValues = cloneStrings(familyKeyValues);
            this.limitationCodeValue = limitationCodeValue;
        }

        public String getControlId() {
            return controlIdValue;
        }

        public String getCoverageType() {
            return coverageTypeValue;
        }

        public List<String> getFamilyKeys() {
            return cloneStrings(familyKeyValues);
        }

        public String getLimitationCode() {
            return limitationCodeValue;
        }
    }

    public static CatalogueReadResult read(
        String exactVersionLabel,
        Set<String> expectedControlIds
    ) {
        if (!isValidRequest(exactVersionLabel, expectedControlIds)) {
            return invalidResult();
        }

        try {
            List<SBS_Control_Mapping__mdt> catalogueRows = [
                SELECT
                    SBS_Version_Label__c,
                    Mapping_Revision__c,
                    Control_Id__c,
                    Scanner_Family_Key__c,
                    Coverage_Type__c,
                    Family_Rank__c,
                    Limitation_Code__c
                FROM SBS_Control_Mapping__mdt
                WHERE SBS_Version_Label__c = :exactVersionLabel
                WITH USER_MODE
                LIMIT :CATALOGUE_ROW_QUERY_LIMIT
            ];

            return validateRows(
                exactVersionLabel,
                expectedControlIds,
                catalogueRows
            );
        } catch (Exception ignoredException) {
            return invalidResult();
        }
    }

    @TestVisible
    private static CatalogueReadResult validateRows(
        String exactVersionLabel,
        Set<String> expectedControlIds,
        List<SBS_Control_Mapping__mdt> suppliedRows
    ) {
        if (
            !isValidRequest(exactVersionLabel, expectedControlIds) ||
            suppliedRows == null
        ) {
            return invalidResult();
        }

        List<SBS_Control_Mapping__mdt> exactVersionRows = new List<SBS_Control_Mapping__mdt>();
        for (SBS_Control_Mapping__mdt suppliedRow : suppliedRows) {
            if (suppliedRow == null) {
                return invalidResult();
            }
            if (suppliedRow.SBS_Version_Label__c == exactVersionLabel) {
                exactVersionRows.add(suppliedRow);
            }
        }

        if (exactVersionRows.isEmpty()) {
            return absentResult();
        }
        if (exactVersionRows.size() > CATALOGUE_ROW_SAFE_LIMIT) {
            return invalidResult();
        }

        Integer highestRevision;
        for (SBS_Control_Mapping__mdt exactVersionRow : exactVersionRows) {
            Integer rowRevision = toPositiveInteger(
                exactVersionRow.Mapping_Revision__c
            );
            if (rowRevision == null) {
                return invalidResult();
            }
            if (highestRevision == null || rowRevision > highestRevision) {
                highestRevision = rowRevision;
            }
        }

        List<SBS_Control_Mapping__mdt> selectedRows = new List<SBS_Control_Mapping__mdt>();
        for (SBS_Control_Mapping__mdt exactVersionRow : exactVersionRows) {
            if (
                toPositiveInteger(exactVersionRow.Mapping_Revision__c) ==
                highestRevision
            ) {
                selectedRows.add(exactVersionRow);
            }
        }

        return validateSelectedRevision(
            exactVersionLabel,
            highestRevision,
            expectedControlIds,
            selectedRows
        );
    }

    private static CatalogueReadResult validateSelectedRevision(
        String exactVersionLabel,
        Integer selectedRevision,
        Set<String> expectedControlIds,
        List<SBS_Control_Mapping__mdt> selectedRows
    ) {
        Set<String> knownFamilyKeys = loadKnownFamilyKeys();
        if (knownFamilyKeys.isEmpty() || selectedRows.isEmpty()) {
            return invalidResult();
        }

        Map<String, ControlAccumulator> controlsById = new Map<String, ControlAccumulator>();
        Set<String> semanticTuples = new Set<String>();

        for (SBS_Control_Mapping__mdt selectedRow : selectedRows) {
            if (
                selectedRow.SBS_Version_Label__c != exactVersionLabel ||
                toPositiveInteger(selectedRow.Mapping_Revision__c) !=
                selectedRevision ||
                !isExactNonBlank(
                    selectedRow.Control_Id__c,
                    CONTROL_ID_MAX_LENGTH
                ) ||
                !expectedControlIds.contains(selectedRow.Control_Id__c) ||
                !ALLOWED_COVERAGE_TYPES.contains(
                    selectedRow.Coverage_Type__c
                ) ||
                !isValidLimitationCode(selectedRow.Limitation_Code__c)
            ) {
                return invalidResult();
            }

            String familyKey = normaliseOptionalValue(
                selectedRow.Scanner_Family_Key__c
            );
            if (
                familyKey != null &&
                (!isExactNonBlank(familyKey, FAMILY_KEY_MAX_LENGTH) ||
                !knownFamilyKeys.contains(familyKey))
            ) {
                return invalidResult();
            }

            Integer familyRank = toInteger(selectedRow.Family_Rank__c);
            if (
                (familyKey == null && selectedRow.Family_Rank__c != null) ||
                (familyKey != null && (familyRank == null || familyRank <= 0))
            ) {
                return invalidResult();
            }

            String semanticTuple = buildSemanticTuple(
                selectedRow.Control_Id__c,
                familyKey
            );
            if (semanticTuples.contains(semanticTuple)) {
                return invalidResult();
            }
            semanticTuples.add(semanticTuple);

            if (!controlsById.containsKey(selectedRow.Control_Id__c)) {
                controlsById.put(
                    selectedRow.Control_Id__c,
                    new ControlAccumulator(selectedRow.Control_Id__c)
                );
            }
            controlsById.get(selectedRow.Control_Id__c)
                .add(
                    selectedRow.Coverage_Type__c,
                    familyKey,
                    familyRank,
                    normaliseOptionalValue(selectedRow.Limitation_Code__c)
                );
        }

        if (
            !hasExactExpectedControls(controlsById.keySet(), expectedControlIds)
        ) {
            return invalidResult();
        }

        List<String> orderedControlIds = new List<String>(
            controlsById.keySet()
        );
        orderedControlIds.sort();

        List<ControlMapping> orderedMappings = new List<ControlMapping>();
        Integer familyRecordCount = 0;
        Map<String, Integer> dispositionCounts = initialiseDispositionCounts();

        for (String controlId : orderedControlIds) {
            ControlAccumulator accumulator = controlsById.get(controlId);
            ControlMapping mapping = accumulator.toValidatedMapping();
            if (mapping == null) {
                return invalidResult();
            }
            orderedMappings.add(mapping);
            familyRecordCount += mapping.getFamilyKeys().size();
            dispositionCounts.put(
                mapping.getCoverageType(),
                dispositionCounts.get(mapping.getCoverageType()) + 1
            );
        }

        if (
            !passesApprovedM1Counts(
                exactVersionLabel,
                selectedRevision,
                expectedControlIds.size(),
                selectedRows.size(),
                familyRecordCount,
                dispositionCounts
            )
        ) {
            return invalidResult();
        }

        return validResult(selectedRevision, orderedMappings);
    }

    private static Boolean isValidRequest(
        String exactVersionLabel,
        Set<String> expectedControlIds
    ) {
        if (
            !isExactNonBlank(exactVersionLabel, VERSION_LABEL_MAX_LENGTH) ||
            expectedControlIds == null ||
            expectedControlIds.isEmpty()
        ) {
            return false;
        }

        for (String expectedControlId : expectedControlIds) {
            if (!isExactNonBlank(expectedControlId, CONTROL_ID_MAX_LENGTH)) {
                return false;
            }
        }
        return true;
    }

    private static Boolean isExactNonBlank(String value, Integer maxLength) {
        return !String.isBlank(value) &&
            value == value.trim() &&
            value.length() <= maxLength;
    }

    private static Boolean isValidLimitationCode(String rawValue) {
        if (String.isBlank(rawValue)) {
            return true;
        }
        return rawValue.length() <= LIMITATION_CODE_MAX_LENGTH &&
            LIMITATION_CODE_REGEX.matcher(rawValue).matches();
    }

    private static String normaliseOptionalValue(String rawValue) {
        return String.isBlank(rawValue) ? null : rawValue;
    }

    private static Integer toPositiveInteger(Decimal rawValue) {
        Integer integerValue = toInteger(rawValue);
        return integerValue != null && integerValue > 0 ? integerValue : null;
    }

    private static Integer toInteger(Decimal rawValue) {
        if (rawValue == null || rawValue != rawValue.setScale(0)) {
            return null;
        }
        return Integer.valueOf(String.valueOf(rawValue.setScale(0)));
    }

    private static Set<String> loadKnownFamilyKeys() {
        Set<String> familyKeys = new Set<String>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            if (entry != null && !String.isBlank(entry.familyKey)) {
                familyKeys.add(entry.familyKey);
            }
        }
        return familyKeys;
    }

    private static String buildSemanticTuple(
        String controlId,
        String familyKey
    ) {
        String safeFamilyKey = familyKey == null ? BLANK_VALUE_KEY : familyKey;
        return String.valueOf(controlId.length()) +
            ':' +
            controlId +
            ':' +
            String.valueOf(safeFamilyKey.length()) +
            ':' +
            safeFamilyKey;
    }

    private static Boolean hasExactExpectedControls(
        Set<String> actualControlIds,
        Set<String> expectedControlIds
    ) {
        if (actualControlIds.size() != expectedControlIds.size()) {
            return false;
        }
        for (String expectedControlId : expectedControlIds) {
            if (!actualControlIds.contains(expectedControlId)) {
                return false;
            }
        }
        return true;
    }

    private static Map<String, Integer> initialiseDispositionCounts() {
        return new Map<String, Integer>{
            COVERAGE_AUTOMATED => 0,
            COVERAGE_PARTIAL_EVIDENCE => 0,
            COVERAGE_MANUAL_REQUIRED => 0,
            COVERAGE_EXTENDED_CHECK => 0,
            COVERAGE_NOT_COVERED => 0
        };
    }

    private static Boolean passesApprovedM1Counts(
        String exactVersionLabel,
        Integer selectedRevision,
        Integer expectedControlCount,
        Integer selectedRecordCount,
        Integer familyRecordCount,
        Map<String, Integer> dispositionCounts
    ) {
        if (
            exactVersionLabel != APPROVED_M1_VERSION ||
            selectedRevision != APPROVED_M1_REVISION
        ) {
            return true;
        }

        return expectedControlCount == APPROVED_M1_CONTROL_COUNT &&
            selectedRecordCount == APPROVED_M1_RECORD_COUNT &&
            familyRecordCount == APPROVED_M1_FAMILY_RECORD_COUNT &&
            dispositionCounts.get(COVERAGE_PARTIAL_EVIDENCE) ==
            APPROVED_M1_PARTIAL_EVIDENCE_COUNT &&
            dispositionCounts.get(COVERAGE_MANUAL_REQUIRED) ==
            APPROVED_M1_MANUAL_REQUIRED_COUNT &&
            dispositionCounts.get(COVERAGE_NOT_COVERED) ==
            APPROVED_M1_NOT_COVERED_COUNT &&
            dispositionCounts.get(COVERAGE_AUTOMATED) == 0 &&
            dispositionCounts.get(COVERAGE_EXTENDED_CHECK) == 0;
    }

    private static CatalogueReadResult absentResult() {
        return new CatalogueReadResult(
            STATE_ABSENT,
            null,
            new List<ControlMapping>(),
            null,
            null
        );
    }

    private static CatalogueReadResult validResult(
        Integer revision,
        List<ControlMapping> mappings
    ) {
        return new CatalogueReadResult(
            STATE_VALID,
            revision,
            mappings,
            null,
            null
        );
    }

    private static CatalogueReadResult invalidResult() {
        return new CatalogueReadResult(
            STATE_INVALID,
            null,
            new List<ControlMapping>(),
            INVALID_CODE,
            INVALID_MESSAGE
        );
    }

    private static List<ControlMapping> cloneMappings(
        List<ControlMapping> sourceMappings
    ) {
        List<ControlMapping> clonedMappings = new List<ControlMapping>();
        if (sourceMappings == null) {
            return clonedMappings;
        }
        for (ControlMapping sourceMapping : sourceMappings) {
            if (sourceMapping != null) {
                clonedMappings.add(
                    new ControlMapping(
                        sourceMapping.controlIdValue,
                        sourceMapping.coverageTypeValue,
                        sourceMapping.familyKeyValues,
                        sourceMapping.limitationCodeValue
                    )
                );
            }
        }
        return clonedMappings;
    }

    private static List<String> cloneStrings(List<String> sourceValues) {
        return sourceValues == null
            ? new List<String>()
            : new List<String>(sourceValues);
    }

    private class ControlAccumulator {
        private String controlId;
        private List<AccumulatedRow> rows = new List<AccumulatedRow>();
        private Set<String> coverageTypes = new Set<String>();
        private Set<String> limitationCodes = new Set<String>();

        private ControlAccumulator(String controlId) {
            this.controlId = controlId;
        }

        private void add(
            String coverageType,
            String familyKey,
            Integer familyRank,
            String limitationCode
        ) {
            rows.add(new AccumulatedRow(familyKey, familyRank));
            coverageTypes.add(coverageType);
            limitationCodes.add(
                limitationCode == null ? BLANK_VALUE_KEY : limitationCode
            );
        }

        private ControlMapping toValidatedMapping() {
            if (coverageTypes.size() != 1 || limitationCodes.size() != 1) {
                return null;
            }

            List<String> coverageTypeValues = new List<String>(coverageTypes);
            List<String> limitationCodeValues = new List<String>(
                limitationCodes
            );
            String coverageType = coverageTypeValues[0];
            String limitationCode = limitationCodeValues[0];
            if (limitationCode == BLANK_VALUE_KEY) {
                limitationCode = null;
            }

            if (
                coverageType == COVERAGE_MANUAL_REQUIRED ||
                coverageType == COVERAGE_NOT_COVERED
            ) {
                if (
                    rows.size() != 1 ||
                    rows[0].familyKey != null ||
                    rows[0].familyRank != null
                ) {
                    return null;
                }
                return new ControlMapping(
                    controlId,
                    coverageType,
                    new List<String>(),
                    limitationCode
                );
            }

            Map<Integer, String> familyByRank = new Map<Integer, String>();
            for (AccumulatedRow row : rows) {
                if (
                    row.familyKey == null ||
                    row.familyRank == null ||
                    familyByRank.containsKey(row.familyRank)
                ) {
                    return null;
                }
                familyByRank.put(row.familyRank, row.familyKey);
            }
            if (familyByRank.isEmpty()) {
                return null;
            }

            List<String> orderedFamilyKeys = new List<String>();
            for (
                Integer expectedRank = 1;
                expectedRank <= rows.size();
                expectedRank++
            ) {
                if (!familyByRank.containsKey(expectedRank)) {
                    return null;
                }
                orderedFamilyKeys.add(familyByRank.get(expectedRank));
            }

            return new ControlMapping(
                controlId,
                coverageType,
                orderedFamilyKeys,
                limitationCode
            );
        }
    }

    private class AccumulatedRow {
        private String familyKey;
        private Integer familyRank;

        private AccumulatedRow(String familyKey, Integer familyRank) {
            this.familyKey = familyKey;
            this.familyRank = familyRank;
        }
    }
}
