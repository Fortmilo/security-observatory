public inherited sharing class SecuritySbsRegistryLoadService {
    public static final String STATUS_KEY_LOADED = 'loaded';
    public static final String STATUS_KEY_LOAD_FAILED = 'load_failed';
    public static final String STATUS_KEY_RETAINED_SCAN_REFERENCE = 'retained_registry_key_in_use';
    public static final String REASON_SUPPORTED_VERSION_ALREADY_LOADED = 'supported_version_already_loaded';
    public static final String REASON_UNSUPPORTED_SBS_VERSION = 'unsupported_sbs_version';

    private static final String SUPPORTED_VERSION_LABEL = 'v0.4.0';
    private static final Integer SUPPORTED_MAPPING_REVISION = 1;
    private static final String SUPPORTED_REGISTRY_KEY = 'SBS_V0_4_0_M1';
    private static final Integer SUPPORTED_CONTROL_COUNT = 45;
    // Finite package-owned identity domain. Exact parity with the checked-in M1
    // catalogue is enforced by test:ip-exclusion. Never populate this set from
    // subscriber records or public custom metadata at runtime, or expose it.
    private static final Set<String> SUPPORTED_CONTROL_KEYS = new Set<String>{
        'SBS-ACS-001',
        'SBS-ACS-002',
        'SBS-ACS-003',
        'SBS-ACS-004',
        'SBS-ACS-005',
        'SBS-ACS-006',
        'SBS-ACS-007',
        'SBS-ACS-008',
        'SBS-ACS-009',
        'SBS-ACS-010',
        'SBS-ACS-011',
        'SBS-ACS-012',
        'SBS-AUTH-001',
        'SBS-AUTH-002',
        'SBS-AUTH-003',
        'SBS-AUTH-004',
        'SBS-CODE-001',
        'SBS-CODE-002',
        'SBS-CODE-003',
        'SBS-CODE-004',
        'SBS-CPORTAL-001',
        'SBS-CPORTAL-002',
        'SBS-DATA-001',
        'SBS-DATA-002',
        'SBS-DATA-003',
        'SBS-DATA-004',
        'SBS-DEP-001',
        'SBS-DEP-002',
        'SBS-DEP-003',
        'SBS-DEP-005',
        'SBS-DEP-006',
        'SBS-FDNS-001',
        'SBS-FILE-001',
        'SBS-FILE-002',
        'SBS-FILE-003',
        'SBS-INT-001',
        'SBS-INT-002',
        'SBS-INT-003',
        'SBS-INT-004',
        'SBS-OAUTH-001',
        'SBS-OAUTH-002',
        'SBS-OAUTH-003',
        'SBS-OAUTH-004',
        'SBS-SECCONF-001',
        'SBS-SECCONF-002'
    };

    public static Boolean isCurrentSupportedControlIdentity(
        String value,
        String controlKey
    ) {
        // String Set membership and equals are case-sensitive. A subscriber can
        // submit a supported value but cannot extend the finite trusted domain.
        return controlKey != null &&
            SUPPORTED_CONTROL_KEYS.contains(controlKey) &&
            value != null &&
            value.equals(SUPPORTED_REGISTRY_KEY + '::' + controlKey);
    }

    private static final String REGISTRY_STATUS_CURRENT = 'Current';
    private static final String REGISTRY_STATUS_SUPERSEDED = 'Superseded';
    private static final String UPLOAD_CUSTOM_PERMISSION = 'Security_Observatory_SBS_Metadata_Upload';
    private static final String OFFICIAL_SOURCE_LABEL = 'Official SBS XML release';
    private static final String ERROR_INVALID_INPUT = 'Parsed SBS registry input is invalid.';
    private static final String ERROR_LOAD_FAILED = 'SBS registry load could not be completed.';
    private static final String ERROR_CURRENT_STATE_FAILED = 'SBS registry current state could not be confirmed.';
    private static final String ERROR_RETAINED_SCAN_REFERENCE = 'SBS registry load was rejected because retained scan evidence references this registry key.';
    private static final String ERROR_SUPPORTED_VERSION_ALREADY_LOADED = 'The supported SBS version is already loaded.';
    private static final String ERROR_UNSUPPORTED_SBS_VERSION = 'SBS version is not currently supported by Security Observatory v1.';
    private static final String ERROR_MAPPING_CATALOGUE_INVALID = 'SBS mapping catalogue validation failed.';

    private static final Integer REGISTRY_KEY_MAX_LENGTH = 80;
    private static final Integer REGISTRY_CONTROL_KEY_MAX_LENGTH = 255;
    private static final Integer NAME_MAX_LENGTH = 80;
    private static final Integer FAMILY_KEYS_MAX_LENGTH = 255;

    private static final Set<String> ALLOWED_COVERAGE_STATUSES = new Set<String>{
        SecuritySbsXmlParserService.COVERAGE_STATUS_AUTOMATED,
        SecuritySbsXmlParserService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
        SecuritySbsXmlParserService.COVERAGE_STATUS_MANUAL_REQUIRED,
        SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_COVERED,
        SecuritySbsXmlParserService.COVERAGE_STATUS_EXTENDED_CHECK,
        SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_EVALUATED
    };

    private static final Set<String> CATALOGUE_COVERAGE_STATUSES = new Set<String>{
        SecuritySbsXmlParserService.COVERAGE_STATUS_PARTIAL_EVIDENCE,
        SecuritySbsXmlParserService.COVERAGE_STATUS_MANUAL_REQUIRED,
        SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_COVERED
    };

    @TestVisible
    private static Boolean forceFailureForTest = false;

    public class RegistryLoadException extends Exception {
    }

    private class ForcedRegistryLoadException extends Exception {
    }

    public class LoadResult {
        public String statusKey;
        public String registryKey;
        public String versionLabel;
        public Integer mappingRevision;
        public Integer loadedControlCount;
    }

    public static LoadResult load(
        SecuritySbsXmlParserService.ParsedRegistry parsed
    ) {
        ParsedInput parsedInput = requireParsedInput(parsed);
        requireLoadPermission();

        if (parsedInput.officialShaped) {
            return loadSupportedOfficialRegistry(parsedInput);
        }

        // sbsRegistryFixture is retained only as an explicit test contract. It
        // is not an additional supported official SBS version in product use.
        if (Test.isRunningTest()) {
            return loadSyntheticFixtureForTest(parsedInput);
        }

        throw new RegistryLoadException(ERROR_UNSUPPORTED_SBS_VERSION);
    }

    private static LoadResult loadSupportedOfficialRegistry(
        ParsedInput parsedInput
    ) {
        requireSupportedOfficialVersion(parsedInput.registry.versionLabel);
        inspectSupportedLifecycleState();

        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult catalogueResult = SecuritySbsMappingCatalogueReaderService.read(
            SUPPORTED_VERSION_LABEL,
            parsedInput.expectedControlIds
        );
        applyApprovedM1Catalogue(parsedInput, catalogueResult);
        rejectIfRetainedStampedScanReferencesKey(SUPPORTED_REGISTRY_KEY);
        return persistNewRegistry(parsedInput, false);
    }

    @TestVisible
    private static LoadResult simulateConcurrentSupportedInsertForTest(
        SecuritySbsXmlParserService.ParsedRegistry parsed
    ) {
        ParsedInput parsedInput = requireParsedInput(parsed);
        requireLoadPermission();
        if (!parsedInput.officialShaped) {
            throw new RegistryLoadException(ERROR_INVALID_INPUT);
        }
        requireSupportedOfficialVersion(parsedInput.registry.versionLabel);
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult catalogueResult = SecuritySbsMappingCatalogueReaderService.read(
            SUPPORTED_VERSION_LABEL,
            parsedInput.expectedControlIds
        );
        applyApprovedM1Catalogue(parsedInput, catalogueResult);
        return persistNewRegistry(parsedInput, false);
    }

    private static LoadResult loadSyntheticFixtureForTest(
        ParsedInput parsedInput
    ) {
        parsedInput.registryKey = deriveSyntheticRegistryKey(
            parsedInput.registry.versionLabel
        );
        populateRegistryControlKeys(parsedInput);
        rejectIfRegistryKeyExistsForSyntheticTest(parsedInput.registryKey);
        rejectIfRetainedStampedScanReferencesKey(parsedInput.registryKey);
        return persistNewRegistry(parsedInput, true);
    }

    private static LoadResult persistNewRegistry(
        ParsedInput parsedInput,
        Boolean syntheticTestFixture
    ) {
        Savepoint savepointToken;
        try {
            savepointToken = Database.setSavepoint();
        } catch (Exception ignoredException) {
            throw new RegistryLoadException(ERROR_LOAD_FAILED);
        }

        try {
            Security_SBS_Registry__c registryRecord = buildRegistryRecord(
                parsedInput
            );
            Database.SaveResult[] registryInsertResults = Database.insert(
                new List<Security_SBS_Registry__c>{ registryRecord },
                false,
                AccessLevel.SYSTEM_MODE
            );
            if (registryInsertResults.size() != 1) {
                throw new RegistryLoadException(ERROR_LOAD_FAILED);
            }
            Database.SaveResult registryInsertResult = registryInsertResults[0];
            if (!registryInsertResult.isSuccess()) {
                if (isDuplicateValueSaveResult(registryInsertResult)) {
                    throw new RegistryLoadException(
                        ERROR_SUPPORTED_VERSION_ALREADY_LOADED
                    );
                }
                throw new RegistryLoadException(ERROR_LOAD_FAILED);
            }

            insertControls(registryRecord.Id, parsedInput);
            if (syntheticTestFixture) {
                demotePreviousCurrentForSyntheticTest(registryRecord.Id);
            }

            if (Test.isRunningTest() && forceFailureForTest == true) {
                throw new ForcedRegistryLoadException('Forced load failure');
            }

            assertExactlyOneCurrentRegistry();

            LoadResult result = new LoadResult();
            result.statusKey = STATUS_KEY_LOADED;
            result.registryKey = parsedInput.registryKey;
            result.versionLabel = parsedInput.registry.versionLabel;
            result.mappingRevision = parsedInput.mappingRevision;
            result.loadedControlCount = parsedInput.controlsByControlId.size();
            return result;
        } catch (RegistryLoadException ex) {
            Database.rollback(savepointToken);
            throw ex;
        } catch (Exception ignoredException) {
            Database.rollback(savepointToken);
            throw new RegistryLoadException(ERROR_LOAD_FAILED);
        }
    }

    public static String reasonCodeFor(Exception exceptionRecord) {
        if (
            hasMessage(exceptionRecord, ERROR_SUPPORTED_VERSION_ALREADY_LOADED)
        ) {
            return REASON_SUPPORTED_VERSION_ALREADY_LOADED;
        }
        if (hasMessage(exceptionRecord, ERROR_UNSUPPORTED_SBS_VERSION)) {
            return REASON_UNSUPPORTED_SBS_VERSION;
        }
        if (hasMessage(exceptionRecord, ERROR_MAPPING_CATALOGUE_INVALID)) {
            return SecuritySbsMappingCatalogueReaderService.INVALID_CODE;
        }
        if (hasMessage(exceptionRecord, ERROR_RETAINED_SCAN_REFERENCE)) {
            return STATUS_KEY_RETAINED_SCAN_REFERENCE;
        }
        return STATUS_KEY_LOAD_FAILED;
    }

    public static String safeMessageFor(Exception exceptionRecord) {
        if (
            hasMessage(exceptionRecord, ERROR_SUPPORTED_VERSION_ALREADY_LOADED)
        ) {
            return ERROR_SUPPORTED_VERSION_ALREADY_LOADED;
        }
        if (hasMessage(exceptionRecord, ERROR_UNSUPPORTED_SBS_VERSION)) {
            return ERROR_UNSUPPORTED_SBS_VERSION;
        }
        if (hasMessage(exceptionRecord, ERROR_MAPPING_CATALOGUE_INVALID)) {
            return ERROR_MAPPING_CATALOGUE_INVALID;
        }
        if (hasMessage(exceptionRecord, ERROR_RETAINED_SCAN_REFERENCE)) {
            return ERROR_RETAINED_SCAN_REFERENCE;
        }
        return ERROR_LOAD_FAILED;
    }

    private static Boolean hasMessage(
        Exception exceptionRecord,
        String expectedMessage
    ) {
        return exceptionRecord != null &&
            exceptionRecord.getMessage() == expectedMessage;
    }

    private static ParsedInput requireParsedInput(
        SecuritySbsXmlParserService.ParsedRegistry parsed
    ) {
        if (
            parsed == null ||
            String.isBlank(parsed.versionLabel) ||
            String.isBlank(parsed.sourceLabel) ||
            parsed.controls == null ||
            parsed.controls.isEmpty() ||
            parsed.controlCount == null ||
            parsed.controlCount != parsed.controls.size()
        ) {
            throw new RegistryLoadException(ERROR_INVALID_INPUT);
        }

        ParsedInput parsedInput = new ParsedInput(parsed);
        for (
            SecuritySbsXmlParserService.ParsedControl control : parsed.controls
        ) {
            requireParsedControl(control);
            if (
                parsedInput.controlsByControlId.containsKey(control.controlKey)
            ) {
                throw new RegistryLoadException(ERROR_INVALID_INPUT);
            }
            parsedInput.controlsByControlId.put(control.controlKey, control);
            parsedInput.expectedControlIds.add(control.controlKey);

            if (
                control.coverageStatus !=
                SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_EVALUATED ||
                !String.isBlank(control.scannerFamilyKey)
            ) {
                parsedInput.officialShaped = false;
            }
        }
        return parsedInput;
    }

    private static void requireParsedControl(
        SecuritySbsXmlParserService.ParsedControl control
    ) {
        if (
            control == null ||
            String.isBlank(control.controlKey) ||
            String.isBlank(control.coverageStatus) ||
            !ALLOWED_COVERAGE_STATUSES.contains(control.coverageStatus)
        ) {
            throw new RegistryLoadException(ERROR_INVALID_INPUT);
        }
    }

    private static void requireLoadPermission() {
        if (!FeatureManagement.checkPermission(UPLOAD_CUSTOM_PERMISSION)) {
            throw new RegistryLoadException(ERROR_LOAD_FAILED);
        }
    }

    private static void requireSupportedOfficialVersion(String versionLabel) {
        if (versionLabel != SUPPORTED_VERSION_LABEL) {
            throw new RegistryLoadException(ERROR_UNSUPPORTED_SBS_VERSION);
        }
    }

    private static void inspectSupportedLifecycleState() {
        try {
            List<Security_SBS_Registry__c> registries = [
                SELECT
                    Registry_Key__c,
                    Version_Label__c,
                    Mapping_Revision__c,
                    Status__c,
                    Is_Current__c
                FROM Security_SBS_Registry__c
                WITH USER_MODE
                LIMIT 2
            ];

            if (registries.isEmpty()) {
                return;
            }
            if (
                registries.size() == 1 &&
                registries[0].Registry_Key__c == SUPPORTED_REGISTRY_KEY &&
                registries[0].Version_Label__c == SUPPORTED_VERSION_LABEL &&
                registries[0].Mapping_Revision__c ==
                SUPPORTED_MAPPING_REVISION &&
                registries[0].Status__c == REGISTRY_STATUS_CURRENT &&
                registries[0].Is_Current__c == true
            ) {
                throw new RegistryLoadException(
                    ERROR_SUPPORTED_VERSION_ALREADY_LOADED
                );
            }
            throw new RegistryLoadException(ERROR_CURRENT_STATE_FAILED);
        } catch (RegistryLoadException ex) {
            throw ex;
        } catch (Exception ignoredException) {
            throw new RegistryLoadException(ERROR_CURRENT_STATE_FAILED);
        }
    }

    private static void applyApprovedM1Catalogue(
        ParsedInput parsedInput,
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult catalogueResult
    ) {
        if (
            catalogueResult == null ||
            catalogueResult.getState() !=
            SecuritySbsMappingCatalogueReaderService.STATE_VALID ||
            catalogueResult.getRevision() != SUPPORTED_MAPPING_REVISION
        ) {
            throwMappingCatalogueInvalid();
        }

        List<SecuritySbsMappingCatalogueReaderService.ControlMapping> mappings = catalogueResult.getMappings();
        if (
            mappings.size() != SUPPORTED_CONTROL_COUNT ||
            mappings.size() != parsedInput.expectedControlIds.size()
        ) {
            throwMappingCatalogueInvalid();
        }

        for (
            SecuritySbsMappingCatalogueReaderService.ControlMapping mapping : mappings
        ) {
            if (
                mapping == null ||
                String.isBlank(mapping.getControlId()) ||
                !parsedInput.expectedControlIds.contains(
                    mapping.getControlId()
                ) ||
                parsedInput.mappingsByControlId.containsKey(
                    mapping.getControlId()
                ) ||
                !CATALOGUE_COVERAGE_STATUSES.contains(
                    mapping.getCoverageType()
                ) ||
                !hasValidMappedFamilies(mapping)
            ) {
                throwMappingCatalogueInvalid();
            }
            parsedInput.mappingsByControlId.put(
                mapping.getControlId(),
                mapping
            );
        }

        if (parsedInput.mappingsByControlId.size() != SUPPORTED_CONTROL_COUNT) {
            throwMappingCatalogueInvalid();
        }

        parsedInput.mappingRevision = SUPPORTED_MAPPING_REVISION;
        parsedInput.catalogueBacked = true;
        parsedInput.registryKey = SUPPORTED_REGISTRY_KEY;
        populateRegistryControlKeys(parsedInput);
    }

    private static Boolean hasValidMappedFamilies(
        SecuritySbsMappingCatalogueReaderService.ControlMapping mapping
    ) {
        List<String> familyKeys = mapping.getFamilyKeys();
        Boolean familiesMustBeBlank =
            mapping.getCoverageType() ==
            SecuritySbsXmlParserService.COVERAGE_STATUS_MANUAL_REQUIRED ||
            mapping.getCoverageType() ==
            SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_COVERED;
        if (familiesMustBeBlank) {
            return familyKeys.isEmpty();
        }
        if (
            mapping.getCoverageType() !=
            SecuritySbsXmlParserService.COVERAGE_STATUS_PARTIAL_EVIDENCE ||
            familyKeys.isEmpty()
        ) {
            return false;
        }
        for (String familyKey : familyKeys) {
            if (String.isBlank(familyKey) || familyKey.contains(';')) {
                return false;
            }
        }
        return String.join(familyKeys, ';').length() <= FAMILY_KEYS_MAX_LENGTH;
    }

    private static void throwMappingCatalogueInvalid() {
        throw new RegistryLoadException(ERROR_MAPPING_CATALOGUE_INVALID);
    }

    private static void populateRegistryControlKeys(ParsedInput parsedInput) {
        for (String controlId : parsedInput.expectedControlIds) {
            String registryControlKey = deriveRegistryControlKey(
                parsedInput.registryKey,
                controlId
            );
            if (parsedInput.registryControlKeys.contains(registryControlKey)) {
                throw new RegistryLoadException(ERROR_INVALID_INPUT);
            }
            parsedInput.registryControlKeys.add(registryControlKey);
        }
    }

    private static void rejectIfRegistryKeyExistsForSyntheticTest(
        String registryKey
    ) {
        try {
            List<Security_SBS_Registry__c> existingRegistries = [
                SELECT Id
                FROM Security_SBS_Registry__c
                WHERE Registry_Key__c = :registryKey
                WITH USER_MODE
                LIMIT 1
            ];
            if (!existingRegistries.isEmpty()) {
                throw new RegistryLoadException(ERROR_LOAD_FAILED);
            }
        } catch (RegistryLoadException ex) {
            throw ex;
        } catch (Exception ignoredException) {
            throw new RegistryLoadException(ERROR_LOAD_FAILED);
        }
    }

    private static void rejectIfRetainedStampedScanReferencesKey(
        String registryKey
    ) {
        if (String.isBlank(registryKey)) {
            throw new RegistryLoadException(ERROR_INVALID_INPUT);
        }

        try {
            Date todayDate = Date.today();
            List<Security_Scan__c> retainedStampedScans = [
                SELECT Id
                FROM Security_Scan__c
                WHERE
                    SBS_Enabled_For_Run__c = TRUE
                    AND SBS_Registry_Key__c = :registryKey
                    AND (RetainUntil__c = NULL
                    OR RetainUntil__c >= :todayDate)
                WITH USER_MODE
                LIMIT 1
            ];

            if (!retainedStampedScans.isEmpty()) {
                throw new RegistryLoadException(ERROR_RETAINED_SCAN_REFERENCE);
            }
        } catch (RegistryLoadException ex) {
            throw ex;
        } catch (Exception ignoredException) {
            throw new RegistryLoadException(ERROR_LOAD_FAILED);
        }
    }

    private static Security_SBS_Registry__c buildRegistryRecord(
        ParsedInput parsedInput
    ) {
        Security_SBS_Registry__c registryRecord = new Security_SBS_Registry__c();
        registryRecord.Name = truncate(
            parsedInput.registryKey,
            NAME_MAX_LENGTH
        );
        registryRecord.Registry_Key__c = parsedInput.registryKey;
        registryRecord.Version_Label__c = parsedInput.registry.versionLabel;
        registryRecord.Source_Label__c = parsedInput.registry.sourceLabel;
        registryRecord.Status__c = REGISTRY_STATUS_CURRENT;
        registryRecord.Is_Current__c = true;
        registryRecord.Loaded_At__c = Datetime.now();
        registryRecord.Control_Count__c = parsedInput.controlsByControlId.size();
        registryRecord.Mapping_Revision__c = parsedInput.mappingRevision;
        return registryRecord;
    }

    private static void insertControls(Id registryId, ParsedInput parsedInput) {
        List<Security_SBS_Control__c> controlRecords = buildControlRecords(
            registryId,
            parsedInput
        );

        Database.SaveResult[] controlResults = Database.insert(
            controlRecords,
            AccessLevel.SYSTEM_MODE
        );
        for (Database.SaveResult controlResult : controlResults) {
            if (!controlResult.isSuccess()) {
                throw new RegistryLoadException(ERROR_LOAD_FAILED);
            }
        }
    }

    @TestVisible
    private static List<Security_SBS_Control__c> buildControlRecordsForTest(
        SecuritySbsXmlParserService.ParsedRegistry parsed,
        SecuritySbsMappingCatalogueReaderService.CatalogueReadResult catalogueResult
    ) {
        ParsedInput parsedInput = requireParsedInput(parsed);
        if (parsedInput.officialShaped) {
            requireSupportedOfficialVersion(parsedInput.registry.versionLabel);
            applyApprovedM1Catalogue(parsedInput, catalogueResult);
        } else {
            parsedInput.registryKey = deriveSyntheticRegistryKey(
                parsedInput.registry.versionLabel
            );
            populateRegistryControlKeys(parsedInput);
        }
        return buildControlRecords(null, parsedInput);
    }

    private static List<Security_SBS_Control__c> buildControlRecords(
        Id registryId,
        ParsedInput parsedInput
    ) {
        List<Security_SBS_Control__c> controlRecords = new List<Security_SBS_Control__c>();
        for (
            SecuritySbsXmlParserService.ParsedControl parsedControl : parsedInput.registry.controls
        ) {
            controlRecords.add(
                buildControlRecord(
                    registryId,
                    deriveRegistryControlKey(
                        parsedInput.registryKey,
                        parsedControl.controlKey
                    ),
                    parsedControl,
                    parsedInput
                )
            );
        }
        return controlRecords;
    }

    private static Security_SBS_Control__c buildControlRecord(
        Id registryId,
        String registryControlKey,
        SecuritySbsXmlParserService.ParsedControl parsedControl,
        ParsedInput parsedInput
    ) {
        String coverageStatus = parsedControl.coverageStatus;
        String singularFamilyKey = parsedControl.scannerFamilyKey;
        String pluralFamilyKeys;

        if (parsedInput.catalogueBacked) {
            SecuritySbsMappingCatalogueReaderService.ControlMapping mapping = parsedInput.mappingsByControlId.get(
                parsedControl.controlKey
            );
            coverageStatus = mapping.getCoverageType();
            List<String> familyKeys = mapping.getFamilyKeys();
            singularFamilyKey = familyKeys.isEmpty() ? null : familyKeys[0];
            pluralFamilyKeys = familyKeys.isEmpty()
                ? null
                : String.join(familyKeys, ';');
        }

        Security_SBS_Control__c controlRecord = new Security_SBS_Control__c();
        controlRecord.Name = truncate(registryControlKey, NAME_MAX_LENGTH);
        controlRecord.Registry__c = registryId;
        controlRecord.Registry_Control_Key__c = registryControlKey;
        controlRecord.Control_Key__c = parsedControl.controlKey;
        controlRecord.Control_Title__c = parsedControl.controlTitle;
        controlRecord.Domain_Label__c = parsedControl.domainLabel;
        controlRecord.Category_Label__c = parsedControl.categoryLabel;
        controlRecord.Coverage_Status__c = coverageStatus;
        controlRecord.Scanner_Family_Key__c = singularFamilyKey;
        controlRecord.Scanner_Family_Keys__c = pluralFamilyKeys;
        controlRecord.Display_Order__c = parsedControl.displayOrder;
        controlRecord.Is_Active__c = true;
        return controlRecord;
    }

    private static void demotePreviousCurrentForSyntheticTest(
        Id newRegistryId
    ) {
        List<Security_SBS_Registry__c> previousCurrentRegistries = [
            SELECT Id, Is_Current__c, Status__c
            FROM Security_SBS_Registry__c
            WHERE
                Id != :newRegistryId
                AND Is_Current__c = TRUE
                AND Status__c = :REGISTRY_STATUS_CURRENT
            WITH USER_MODE
            LIMIT 2
        ];
        if (previousCurrentRegistries.size() > 1) {
            throw new RegistryLoadException(ERROR_CURRENT_STATE_FAILED);
        }
        if (previousCurrentRegistries.isEmpty()) {
            return;
        }

        Security_SBS_Registry__c previousCurrent = previousCurrentRegistries[0];
        previousCurrent.Is_Current__c = false;
        previousCurrent.Status__c = REGISTRY_STATUS_SUPERSEDED;
        Database.SaveResult updateResult = Database.update(
            previousCurrent,
            AccessLevel.SYSTEM_MODE
        );
        if (!updateResult.isSuccess()) {
            throw new RegistryLoadException(ERROR_LOAD_FAILED);
        }
    }

    private static void assertExactlyOneCurrentRegistry() {
        List<Security_SBS_Registry__c> currentRegistries = [
            SELECT Id
            FROM Security_SBS_Registry__c
            WHERE Is_Current__c = TRUE AND Status__c = :REGISTRY_STATUS_CURRENT
            WITH USER_MODE
            LIMIT 2
        ];
        if (currentRegistries.size() != 1) {
            throw new RegistryLoadException(ERROR_CURRENT_STATE_FAILED);
        }
    }

    private static Boolean isDuplicateValueSaveResult(
        Database.SaveResult saveResult
    ) {
        if (saveResult == null || saveResult.isSuccess()) {
            return false;
        }
        Boolean foundError = false;
        Boolean everyErrorIsDuplicateValue = true;
        for (Database.Error errorRecord : saveResult.getErrors()) {
            foundError = true;
            if (
                errorRecord == null ||
                errorRecord.getStatusCode() != StatusCode.DUPLICATE_VALUE
            ) {
                everyErrorIsDuplicateValue = false;
            }
        }
        return foundError && everyErrorIsDuplicateValue;
    }

    @TestVisible
    private static String deriveSyntheticRegistryKey(String versionLabel) {
        String baseKey = normaliseKeySegment(versionLabel);
        if (String.isBlank(baseKey)) {
            throw new RegistryLoadException(ERROR_INVALID_INPUT);
        }
        return truncate('SBS_' + baseKey, REGISTRY_KEY_MAX_LENGTH);
    }

    private static String deriveRegistryControlKey(
        String registryKey,
        String controlKey
    ) {
        if (String.isBlank(registryKey) || String.isBlank(controlKey)) {
            throw new RegistryLoadException(ERROR_INVALID_INPUT);
        }
        return truncate(
            registryKey + '::' + controlKey,
            REGISTRY_CONTROL_KEY_MAX_LENGTH
        );
    }

    private static String normaliseKeySegment(String value) {
        String normalised = String.isBlank(value) ? '' : value.trim();
        normalised = normalised.toUpperCase();
        normalised = normalised.replaceAll('[^A-Z0-9]+', '_');
        while (normalised.contains('__')) {
            normalised = normalised.replace('__', '_');
        }
        while (normalised.startsWith('_')) {
            normalised = normalised.substring(1);
        }
        while (normalised.endsWith('_')) {
            normalised = normalised.substring(0, normalised.length() - 1);
        }
        return normalised;
    }

    private static String truncate(String value, Integer maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength);
    }

    private class ParsedInput {
        private SecuritySbsXmlParserService.ParsedRegistry registry;
        private Map<String, SecuritySbsXmlParserService.ParsedControl> controlsByControlId;
        private Set<String> expectedControlIds;
        private Set<String> registryControlKeys;
        private Map<String, SecuritySbsMappingCatalogueReaderService.ControlMapping> mappingsByControlId;
        private Boolean officialShaped;
        private Boolean catalogueBacked;
        private String registryKey;
        private Integer mappingRevision;

        private ParsedInput(
            SecuritySbsXmlParserService.ParsedRegistry registry
        ) {
            this.registry = registry;
            this.controlsByControlId = new Map<String, SecuritySbsXmlParserService.ParsedControl>();
            this.expectedControlIds = new Set<String>();
            this.registryControlKeys = new Set<String>();
            this.mappingsByControlId = new Map<String, SecuritySbsMappingCatalogueReaderService.ControlMapping>();
            this.officialShaped = registry.sourceLabel == OFFICIAL_SOURCE_LABEL;
            this.catalogueBacked = false;
        }
    }
}
