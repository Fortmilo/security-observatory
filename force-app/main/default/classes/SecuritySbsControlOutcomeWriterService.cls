public inherited sharing class SecuritySbsControlOutcomeWriterService {
    public static final Integer MAX_CONTROL_COUNT = SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
    @TestVisible
    private static final String DETAIL_TYPE = 'sbs_control_outcome';
    @TestVisible
    private static final String STATUS_RISK_EVIDENCE = 'Risk evidence';
    @TestVisible
    private static final String STATUS_NO_RISK_EVIDENCE = 'No risk evidence surfaced';
    @TestVisible
    private static final String STATUS_UNKNOWN_ERROR = 'Unknown/Error';
    @TestVisible
    private static final String STATUS_NOT_ASSESSED = 'Not assessed';
    private static final String REASON_SOURCE_VISIBILITY_LIMITED = 'source_visibility_limited';
    private static final String SECTION_NAME = 'SBS Control Outcomes';
    private static final String DETAIL_KEY_PREFIX = 'sbs_control_outcome:';
    private static final String HASHED_CONTROL_KEY_PREFIX = 'sbs_control_key_sha256_';
    private static final Integer QUERY_LIMIT = 50000;
    private static final Integer REGISTRY_KEY_MAX_LENGTH = 80;
    private static final Integer STAMP_LABEL_MAX_LENGTH = 80;
    private static final Integer CONTROL_ID_MAX_LENGTH = 120;
    private static final Integer EVIDENCE_MAX_LENGTH = 255;
    private static final Integer HASH_HEX_LENGTH = 32;
    private static final String DEGRADED_FAMILY_READ_MESSAGE = 'SBS control outcome persistence was refused because required retained evidence could not be read.';

    private static final Set<String> REGISTRY_NOT_ASSESSED_COVERAGE_STATUSES = new Set<String>{
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED,
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED,
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED
    };

    private static final Set<String> REGISTRY_EXTENDED_COVERAGE_STATUSES = new Set<String>{
        SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK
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

    @TestVisible
    private static Boolean forcePersistenceFailureForTest = false;

    public class SecuritySbsControlOutcomeWriterException extends Exception {
    }

    private class ScanContext {
        Id scanId;
        Date retainUntil;
        Id sourceOrgId;
        Boolean sbsEnabledForRun;
        String overlayMode;
        String registryKey;
        String registryVersion;
        Datetime registryLoadedAt;
    }

    @TestVisible
    private class ControlMapping {
        @TestVisible
        String controlId;
        @TestVisible
        List<String> orderedFamilyKeys = new List<String>();
        @TestVisible
        String coverageStatus;
    }

    @TestVisible
    private class FindingRollup {
        public List<FindingEvidence> findings = new List<FindingEvidence>();
    }

    @TestVisible
    private class FindingEvidence {
        public String identityKey;
        public String findingKey;

        public FindingEvidence(String identityKey, String findingKey) {
            this.identityKey = identityKey;
            this.findingKey = findingKey;
        }
    }

    @TestVisible
    private class Outcome {
        public String status;
        public String findingKey;
        public Integer countValue;
    }

    public static void persistForScan(Id scanId) {
        if (scanId == null) {
            return;
        }

        ScanContext scan = loadScanContext(scanId);
        if (!isStampedSbsOverlay(scan)) {
            return;
        }

        Security_SBS_Registry__c stampedRegistry = resolveStampedRegistry(scan);
        if (stampedRegistry == null) {
            return;
        }

        Map<String, ControlMapping> mappingsByControlId = loadActiveControlMappings(
            stampedRegistry.Id
        );
        if (mappingsByControlId.isEmpty()) {
            return;
        }

        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusesByKey = loadFamilyStatuses(
            scan.scanId
        );
        refuseDegradedMappedFamily(mappingsByControlId, familyStatusesByKey);
        Map<String, FindingRollup> findingsByFamily = loadFindingRollups(
            scan.scanId
        );

        Datetime observedAt = System.now();
        List<String> controlIds = new List<String>(
            mappingsByControlId.keySet()
        );
        controlIds.sort();
        List<Security_Scan_Detail__c> rows = new List<Security_Scan_Detail__c>();
        Map<String, String> coverageStatusByDetailKey = new Map<String, String>();
        for (String controlId : controlIds) {
            ControlMapping mapping = mappingsByControlId.get(controlId);
            Outcome outcome = deriveOutcome(
                mapping,
                familyStatusesByKey,
                findingsByFamily
            );
            Security_Scan_Detail__c row = buildOutcomeRow(
                scan,
                mapping,
                outcome,
                observedAt
            );
            rows.add(row);
            coverageStatusByDetailKey.put(
                row.DetailKey__c,
                mapping.coverageStatus
            );
        }

        upsertOutcomeRows(rows, coverageStatusByDetailKey);
    }

    private static ScanContext loadScanContext(Id scanId) {
        List<Security_Scan__c> scans = [
            SELECT
                Id,
                RetainUntil__c,
                Source_Org__c,
                SBS_Enabled_For_Run__c,
                SBS_Overlay_Mode__c,
                SBS_Registry_Key__c,
                SBS_Registry_Version__c,
                SBS_Registry_Loaded_At__c
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];
        if (scans.isEmpty()) {
            return null;
        }

        Security_Scan__c scanRecord = scans[0];
        ScanContext context = new ScanContext();
        context.scanId = scanRecord.Id;
        context.retainUntil = scanRecord.RetainUntil__c;
        context.sourceOrgId = scanRecord.Source_Org__c;
        context.sbsEnabledForRun = scanRecord.SBS_Enabled_For_Run__c;
        context.overlayMode = scanRecord.SBS_Overlay_Mode__c;
        context.registryKey = scanRecord.SBS_Registry_Key__c;
        context.registryVersion = scanRecord.SBS_Registry_Version__c;
        context.registryLoadedAt = scanRecord.SBS_Registry_Loaded_At__c;
        return context;
    }

    private static Boolean isStampedSbsOverlay(ScanContext scan) {
        if (scan == null || scan.sbsEnabledForRun != true) {
            return false;
        }

        return scan.overlayMode ==
            SecuritySbsScanStampService.OVERLAY_MODE_SBS_OVERLAY &&
            !String.isBlank(normaliseSafeRegistryKey(scan.registryKey)) &&
            !String.isBlank(normaliseSafeStampLabel(scan.registryVersion)) &&
            scan.registryLoadedAt != null;
    }

    private static Security_SBS_Registry__c resolveStampedRegistry(
        ScanContext scan
    ) {
        String registryKey = normaliseSafeRegistryKey(scan.registryKey);
        String registryVersion = normaliseSafeStampLabel(scan.registryVersion);
        if (
            String.isBlank(registryKey) ||
            String.isBlank(registryVersion) ||
            scan.registryLoadedAt == null
        ) {
            return null;
        }

        try {
            List<Security_SBS_Registry__c> registries = [
                SELECT Id, Registry_Key__c, Version_Label__c, Loaded_At__c
                FROM Security_SBS_Registry__c
                WHERE Registry_Key__c = :registryKey
                WITH USER_MODE
                LIMIT 2
            ];
            if (registries.size() != 1) {
                return null;
            }

            Security_SBS_Registry__c registry = registries[0];
            if (
                normaliseSafeRegistryKey(registry.Registry_Key__c) !=
                registryKey ||
                normaliseSafeStampLabel(registry.Version_Label__c) !=
                registryVersion ||
                registry.Loaded_At__c == null ||
                registry.Loaded_At__c != scan.registryLoadedAt
            ) {
                return null;
            }

            return registry;
        } catch (Exception ex) {
            return null;
        }
    }

    private static Map<String, ControlMapping> loadActiveControlMappings(
        Id registryId
    ) {
        Map<String, ControlMapping> mappingsByControlId = new Map<String, ControlMapping>();
        if (registryId == null) {
            return mappingsByControlId;
        }

        for (Security_SBS_Control__c controlRecord : [
            SELECT
                Id,
                Registry_Control_Key__c,
                Control_Key__c,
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
            LIMIT :MAX_CONTROL_COUNT
        ]) {
            String controlId = buildStoredControlKey(controlRecord);
            if (
                String.isBlank(controlId) ||
                mappingsByControlId.containsKey(controlId)
            ) {
                continue;
            }

            ControlMapping mapping = new ControlMapping();
            mapping.controlId = controlId;
            SecuritySbsMappingService.CopiedFamilyResolution familyResolution = SecuritySbsMappingService.resolveCopiedFamilyKeys(
                controlRecord.Scanner_Family_Keys__c,
                controlRecord.Scanner_Family_Key__c
            );
            if (familyResolution.isValid == true) {
                mapping.orderedFamilyKeys.addAll(
                    familyResolution.orderedFamilyKeys
                );
            }
            String coverageStatus = normaliseCoverageStatus(
                controlRecord.Coverage_Status__c
            );
            mapping.coverageStatus = requiresScannerFamilyMapping(
                    coverageStatus
                ) &&
                (familyResolution.isValid != true ||
                mapping.orderedFamilyKeys.isEmpty())
                ? SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED
                : coverageStatus;
            mappingsByControlId.put(controlId, mapping);
        }

        return mappingsByControlId;
    }

    private static Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> loadFamilyStatuses(
        Id scanId
    ) {
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statusesByKey = new Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scanId
            )
        ) {
            String familyKey = normaliseFamilyKey(
                status == null ? null : status.familyKey
            );
            if (!String.isBlank(familyKey)) {
                statusesByKey.put(familyKey, status);
            }
        }
        return statusesByKey;
    }

    private static void refuseDegradedMappedFamily(
        Map<String, ControlMapping> mappingsByControlId,
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusesByKey
    ) {
        if (
            mappingsByControlId == null ||
            mappingsByControlId.isEmpty() ||
            familyStatusesByKey == null ||
            familyStatusesByKey.isEmpty()
        ) {
            return;
        }

        for (ControlMapping mapping : mappingsByControlId.values()) {
            if (mapping == null || mapping.orderedFamilyKeys == null) {
                continue;
            }
            for (String familyKey : mapping.orderedFamilyKeys) {
                SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = familyStatusesByKey.get(
                    normaliseFamilyKey(familyKey)
                );
                if (
                    status != null &&
                    status.safeReasonCode ==
                    SecurityScannerFamilyEvidenceService.REASON_FAMILY_EVIDENCE_READ_FAILED
                ) {
                    throw new SecuritySbsControlOutcomeWriterException(
                        DEGRADED_FAMILY_READ_MESSAGE
                    );
                }
            }
        }
    }

    private static Map<String, FindingRollup> loadFindingRollups(Id scanId) {
        Map<String, FindingRollup> findingsByFamily = new Map<String, FindingRollup>();
        for (Security_Finding__c finding : [
            SELECT Id, FindingKey__c, ScannerFamilyKey__c
            FROM Security_Finding__c
            WHERE SecurityScan__c = :scanId
            WITH USER_MODE
            ORDER BY FindingKey__c ASC NULLS LAST, CreatedDate ASC
            LIMIT :QUERY_LIMIT
        ]) {
            // Persisted row attribution is the retained SBS evidence boundary.
            // Null historical attribution is intentionally not reconstructed.
            String familyKey = normaliseFamilyKey(finding.ScannerFamilyKey__c);
            if (String.isBlank(familyKey)) {
                continue;
            }

            if (!findingsByFamily.containsKey(familyKey)) {
                findingsByFamily.put(familyKey, new FindingRollup());
            }
            FindingRollup rollup = findingsByFamily.get(familyKey);
            rollup.findings.add(
                new FindingEvidence(
                    String.valueOf(finding.Id),
                    truncate(finding.FindingKey__c, 255)
                )
            );
        }
        return findingsByFamily;
    }

    @TestVisible
    private static Outcome deriveOutcome(
        ControlMapping mapping,
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusesByKey,
        Map<String, FindingRollup> findingsByFamily
    ) {
        Outcome outcome = new Outcome();
        outcome.countValue = 0;

        if (isRegistryNotAssessed(mapping)) {
            outcome.status = STATUS_NOT_ASSESSED;
            return outcome;
        }

        List<String> orderedFamilyKeys = buildOrderedFamilyKeys(mapping);
        if (orderedFamilyKeys.isEmpty()) {
            outcome.status = STATUS_NOT_ASSESSED;
            return outcome;
        }

        outcome = resolveMappedFamilyOutcome(
            orderedFamilyKeys,
            buildFamilyStatesByKey(orderedFamilyKeys, familyStatusesByKey),
            findingsByFamily
        );

        Boolean retentionDepthReachedByDesign = hasRetentionDepthReason(
            orderedFamilyKeys,
            familyStatusesByKey
        );
        if (
            outcome.status == STATUS_NO_RISK_EVIDENCE &&
            retentionDepthReachedByDesign &&
            mapping.coverageStatus !=
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE
        ) {
            outcome.status = STATUS_NOT_ASSESSED;
            outcome.findingKey = null;
            outcome.countValue = 0;
        }

        if (
            outcome.status == STATUS_NO_RISK_EVIDENCE &&
            hasSourceVisibilityLimitation(orderedFamilyKeys, familyStatusesByKey)
        ) {
            outcome.status = STATUS_NOT_ASSESSED;
            outcome.findingKey = null;
            outcome.countValue = 0;
        }

        if (
            outcome.status != STATUS_RISK_EVIDENCE &&
            isExtendedCoverage(mapping) &&
            retentionDepthReachedByDesign != true
        ) {
            outcome.status = STATUS_UNKNOWN_ERROR;
            outcome.findingKey = null;
            outcome.countValue = 0;
            return outcome;
        }

        return outcome;
    }

    private static Boolean hasRetentionDepthReason(
        List<String> orderedFamilyKeys,
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusesByKey
    ) {
        if (orderedFamilyKeys == null || familyStatusesByKey == null) {
            return false;
        }
        for (String familyKey : orderedFamilyKeys) {
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = familyStatusesByKey.get(
                normaliseFamilyKey(familyKey)
            );
            if (
                status != null &&
                status.safeReasonCode ==
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            ) {
                return true;
            }
        }
        return false;
    }

    private static Boolean hasSourceVisibilityLimitation(
        List<String> orderedFamilyKeys,
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusesByKey
    ) {
        if (orderedFamilyKeys == null || familyStatusesByKey == null) {
            return false;
        }
        for (String familyKey : orderedFamilyKeys) {
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = familyStatusesByKey.get(
                normaliseFamilyKey(familyKey)
            );
            if (
                status != null &&
                (status.evidenceState == SecurityScannerFamilyEvidenceService.STATE_OBSERVED ||
                    status.evidenceState == SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED) &&
                status.safeReasonCode == REASON_SOURCE_VISIBILITY_LIMITED
            ) {
                return true;
            }
        }
        return false;
    }

    private static List<String> buildOrderedFamilyKeys(ControlMapping mapping) {
        return mapping == null ||
            mapping.orderedFamilyKeys == null
            ? new List<String>()
            : new List<String>(mapping.orderedFamilyKeys);
    }

    private static Map<String, String> buildFamilyStatesByKey(
        List<String> orderedFamilyKeys,
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatusesByKey
    ) {
        Map<String, String> familyStatesByKey = new Map<String, String>();
        for (String familyKey : orderedFamilyKeys) {
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = familyStatusesByKey ==
                null
                ? null
                : familyStatusesByKey.get(familyKey);
            familyStatesByKey.put(
                familyKey,
                status == null ? null : status.evidenceState
            );
        }
        return familyStatesByKey;
    }

    @TestVisible
    private static Outcome resolveMappedFamilyOutcome(
        List<String> rawOrderedFamilyKeys,
        Map<String, String> rawFamilyStatesByKey,
        Map<String, FindingRollup> findingsByFamily
    ) {
        Outcome outcome = new Outcome();
        outcome.countValue = 0;

        List<String> orderedFamilyKeys = new List<String>();
        Set<String> seenFamilyKeys = new Set<String>();
        if (rawOrderedFamilyKeys != null) {
            for (String rawFamilyKey : rawOrderedFamilyKeys) {
                String familyKey = normaliseFamilyKey(rawFamilyKey);
                if (
                    !String.isBlank(familyKey) &&
                    !seenFamilyKeys.contains(familyKey)
                ) {
                    seenFamilyKeys.add(familyKey);
                    orderedFamilyKeys.add(familyKey);
                }
            }
        }

        if (orderedFamilyKeys.isEmpty()) {
            outcome.status = STATUS_NOT_ASSESSED;
            return outcome;
        }

        Set<String> seenFindingIdentities = new Set<String>();
        for (String familyKey : orderedFamilyKeys) {
            FindingRollup rollup = findingsByFamily == null
                ? null
                : findingsByFamily.get(familyKey);
            if (rollup == null || rollup.findings == null) {
                continue;
            }

            for (FindingEvidence finding : rollup.findings) {
                if (finding == null || String.isBlank(finding.identityKey)) {
                    continue;
                }
                String identityKey = finding.identityKey.trim();
                if (seenFindingIdentities.contains(identityKey)) {
                    continue;
                }

                seenFindingIdentities.add(identityKey);
                outcome.countValue++;
                if (
                    String.isBlank(outcome.findingKey) &&
                    !String.isBlank(finding.findingKey)
                ) {
                    outcome.findingKey = truncate(finding.findingKey, 255);
                }
            }
        }

        Boolean hasInvalidState = false;
        Boolean hasSkippedState = false;
        Boolean allFamiliesSuccessful = true;
        for (String familyKey : orderedFamilyKeys) {
            String familyState = normaliseFamilyState(
                rawFamilyStatesByKey == null
                    ? null
                    : rawFamilyStatesByKey.get(familyKey)
            );
            if (
                familyState ==
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED ||
                familyState ==
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
            ) {
                continue;
            }

            allFamiliesSuccessful = false;
            if (
                familyState ==
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED
            ) {
                hasSkippedState = true;
            } else {
                hasInvalidState = true;
            }
        }

        if (hasInvalidState) {
            outcome.status = STATUS_UNKNOWN_ERROR;
        } else if (allFamiliesSuccessful && outcome.countValue > 0) {
            outcome.status = STATUS_RISK_EVIDENCE;
        } else if (allFamiliesSuccessful) {
            outcome.status = STATUS_NO_RISK_EVIDENCE;
        } else if (hasSkippedState) {
            outcome.status = STATUS_NOT_ASSESSED;
        } else {
            outcome.status = STATUS_UNKNOWN_ERROR;
        }
        return outcome;
    }

    private static Boolean isRegistryNotAssessed(ControlMapping mapping) {
        return mapping != null &&
            REGISTRY_NOT_ASSESSED_COVERAGE_STATUSES.contains(
                normaliseCoverageStatus(mapping.coverageStatus)
            );
    }

    private static Boolean isExtendedCoverage(ControlMapping mapping) {
        return mapping != null &&
            REGISTRY_EXTENDED_COVERAGE_STATUSES.contains(
                normaliseCoverageStatus(mapping.coverageStatus)
            );
    }

    private static Security_Scan_Detail__c buildOutcomeRow(
        ScanContext scan,
        ControlMapping mapping,
        Outcome outcome,
        Datetime observedAt
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.scanId;
        detail.DetailKey__c = buildDetailKey(scan.scanId, mapping.controlId);
        detail.Section__c = SECTION_NAME;
        detail.DetailType__c = DETAIL_TYPE;
        detail.MetricKey__c = mapping.controlId;
        detail.Status__c = outcome.status;
        detail.FindingKey__c = outcome.findingKey;
        detail.ApiType__c = null;
        detail.Count__c = outcome.countValue;
        detail.Evidence__c = buildEvidenceSummary(mapping, outcome);
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = observedAt;
        detail.RetainUntil__c = scan.retainUntil;
        detail.Source_Org__c = scan.sourceOrgId;
        return detail;
    }

    private static void upsertOutcomeRows(
        List<Security_Scan_Detail__c> rows,
        Map<String, String> coverageStatusByDetailKey
    ) {
        if (rows == null || rows.isEmpty()) {
            return;
        }

        if (rows.size() > MAX_CONTROL_COUNT) {
            throw new SecuritySbsControlOutcomeWriterException(
                'SBS control outcome row limit was exceeded.'
            );
        }

        if (Test.isRunningTest() && forcePersistenceFailureForTest == true) {
            throw new SecuritySbsControlOutcomeWriterException(
                'Forced SBS control outcome writer persistence failure for test.'
            );
        }

        Database.UpsertResult[] results = Database.upsert(
            rows,
            Security_Scan_Detail__c.Fields.DetailKey__c,
            AccessLevel.USER_MODE
        );
        List<Security_Scan_Detail__c> retainedCoverageUpdates = new List<Security_Scan_Detail__c>();
        for (Integer index = 0; index < results.size(); index++) {
            Database.UpsertResult result = results[index];
            if (!result.isSuccess()) {
                throw new SecuritySbsControlOutcomeWriterException(
                    'SBS control outcome rows could not be persisted.'
                );
            }

            Security_Scan_Detail__c sourceRow = rows[index];
            retainedCoverageUpdates.add(
                new Security_Scan_Detail__c(
                    Id = result.getId(),
                    SBS_Coverage_Status__c = coverageStatusByDetailKey == null
                        ? SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED
                        : coverageStatusByDetailKey.get(sourceRow.DetailKey__c)
                )
            );
        }

        Database.SaveResult[] coverageResults = Database.update(
            retainedCoverageUpdates,
            AccessLevel.SYSTEM_MODE
        );
        for (Database.SaveResult result : coverageResults) {
            if (!result.isSuccess()) {
                throw new SecuritySbsControlOutcomeWriterException(
                    'SBS control outcome coverage could not be retained.'
                );
            }
        }
    }

    private static Boolean requiresScannerFamilyMapping(String coverageStatus) {
        return coverageStatus ==
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED ||
            coverageStatus ==
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE ||
            coverageStatus ==
            SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK;
    }

    private static String buildDetailKey(Id scanId, String controlId) {
        return DETAIL_KEY_PREFIX + String.valueOf(scanId) + ':' + controlId;
    }

    private static String buildEvidenceSummary(
        ControlMapping mapping,
        Outcome outcome
    ) {
        String summary =
            'SBS control ' +
            mapping.controlId +
            ' recorded outcome ' +
            outcome.status +
            '.';

        if (
            mapping.orderedFamilyKeys != null &&
            !mapping.orderedFamilyKeys.isEmpty()
        ) {
            summary +=
                ' Required scanner families: ' +
                String.join(mapping.orderedFamilyKeys, '; ') +
                '.';
        }

        if (outcome.countValue != null && outcome.countValue > 0) {
            summary += ' Related finding count ' + outcome.countValue + '.';
        }

        return truncate(summary, EVIDENCE_MAX_LENGTH);
    }

    private static String normaliseSafeRegistryKey(String value) {
        String text = normaliseSafeText(value, REGISTRY_KEY_MAX_LENGTH);
        if (String.isBlank(text) || !containsOnlySafeKeyCharacters(text)) {
            return null;
        }
        return text;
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

        return buildHashedControlKey(controlRecord);
    }

    private static String normaliseSafeControlId(String value) {
        String text = normaliseSafeText(value, CONTROL_ID_MAX_LENGTH);
        return String.isBlank(text) ? null : text;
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

    private static String normaliseSafeStampLabel(String value) {
        return normaliseSafeText(value, STAMP_LABEL_MAX_LENGTH);
    }

    private static String normaliseSafeText(String value, Integer maxLength) {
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

        if (containsForbiddenTextFragment(text)) {
            return null;
        }

        if (maxLength != null && text.length() > maxLength) {
            return text.substring(0, maxLength);
        }
        return text;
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

    private static String normaliseFamilyKey(String value) {
        return String.isBlank(value)
            ? null
            : value.trim().toLowerCase().replace('-', '_').replace(' ', '_');
    }

    private static String normaliseFamilyState(String value) {
        return String.isBlank(value)
            ? SecurityScannerFamilyEvidenceService.STATE_UNKNOWN
            : value.trim().toLowerCase().replace('-', '_').replace(' ', '_');
    }

    @TestVisible
    private static String normaliseCoverageStatus(String value) {
        String key = normaliseCoverageStatusKey(value);
        if (key == 'automated') {
            return SecuritySbsRegistryInventoryService.COVERAGE_STATUS_AUTOMATED;
        }
        if (key == 'partial_evidence') {
            return SecuritySbsRegistryInventoryService.COVERAGE_STATUS_PARTIAL_EVIDENCE;
        }
        if (key == 'manual_required') {
            return SecuritySbsRegistryInventoryService.COVERAGE_STATUS_MANUAL_REQUIRED;
        }
        if (key == 'not_covered') {
            return SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_COVERED;
        }
        if (key == 'extended_check') {
            return SecuritySbsRegistryInventoryService.COVERAGE_STATUS_EXTENDED_CHECK;
        }
        if (key == 'not_evaluated') {
            return SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED;
        }
        return SecuritySbsRegistryInventoryService.COVERAGE_STATUS_NOT_EVALUATED;
    }

    private static String normaliseCoverageStatusKey(String value) {
        String text = normaliseSafeText(value, STAMP_LABEL_MAX_LENGTH);
        if (String.isBlank(text)) {
            return null;
        }

        String key = text.toLowerCase().replaceAll('[^a-z0-9]+', '_');
        while (key.contains('__')) {
            key = key.replace('__', '_');
        }
        while (key.startsWith('_')) {
            key = key.substring(1);
        }
        while (key.endsWith('_')) {
            key = key.substring(0, key.length() - 1);
        }
        return key;
    }

    private static String truncate(String value, Integer maxLength) {
        if (value == null || maxLength == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength);
    }
}
