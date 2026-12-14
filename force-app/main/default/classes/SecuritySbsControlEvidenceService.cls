public inherited sharing class SecuritySbsControlEvidenceService {
    private static final Integer FINDING_RETURN_LIMIT = 50;
    private static final Integer DETAIL_RETURN_LIMIT = 200;
    private static final Integer POPULATION_QUERY_HARD_LIMIT = 30000;
    private static final Integer QUERY_ROW_SAFETY_RESERVE = 5000;
    private static final Integer KEY_MAX_LENGTH = 255;
    private static final Integer LABEL_MAX_LENGTH = 255;
    private static final Integer EVIDENCE_MAX_LENGTH = 2000;
    private static final Integer RECOMMENDATION_MAX_LENGTH = 1000;

    private static final String STATE_AVAILABLE = 'Available';
    private static final String STATE_PARTIALLY_AVAILABLE = 'PartiallyAvailable';
    private static final String STATE_AGGREGATE_ONLY = 'AggregateOnly';
    private static final String STATE_HISTORICAL_UNAVAILABLE = 'HistoricalUnavailable';
    private static final String STATE_UNAVAILABLE = 'Unavailable';

    private static final String HISTORICAL_LIMITATION = 'Supporting evidence is not available for this scan. This scan was taken before per-row scanner attribution was retained. The count is authoritative and has not been reinterpreted.';
    private static final String ACS_007_LIMITATION = 'API access evidence identifies retained users with API access but does not prove that every returned user is a recognised non-human identity.';
    private static final String ACS_008_LIMITATION = 'API access and permission-risk evidence are not joined to prove that the same retained identity has broad privileges.';
    private static final String OAUTH_001_LIMITATION = 'Only retained inactive-user OAuth authorisations are available as item-level evidence; other OAuth evidence remains aggregate.';

    /*
     * Source-proven Security_Scan_Detail__c retention caps. Each non-zero
     * value is the production scanner's MAX_DETAIL_ROWS constant.
     * ConnectedAppScanner retains assets/snapshots/sources and one source-
     * coverage row on collection failure. That row is family coverage, not
     * item-level affected evidence, so its retained detail cap remains zero.
     * UserSecurityScanner owns user_security rows. LoginHistoryScanner owns
     * login_history rows.
     */
    @TestVisible
    private static final Map<String, Integer> RETAINED_DETAIL_CAP_BY_FAMILY = new Map<String, Integer>{
        'connected_apps' => 0,
        'oauth_tokens' => 1000,
        'user_security' => 1000,
        'auth_sessions' => 1000,
        'login_history' => 1000,
        'identity_policy_drift' => 1000,
        'delegated_admin' => 1000,
        'login_access' => 1000,
        'health_check' => 1000,
        'certificates' => 2000,
        'named_credentials' => 3000,
        'site_exposure' => 3000,
        'api_access' => 1000,
        'external_endpoints' => 1000,
        'setup_audit' => 1000,
        'data_exfiltration' => 1000,
        'permission_risk' => 1000,
        'package_licences' => 1000,
        'permission_set_licences' => 1000,
        'salesforce_user_licences' => 1000
    };

    @TestVisible
    private static Boolean testForceQueryFailure = false;

    @TestVisible
    private static Integer testSupportingQueryBudgetOverride;

    private class EvidenceQueryException extends Exception {
    }

    private class ProjectedDetail {
        SecurityObservatoryController.SbsControlEvidenceDetailRow row;
        String affectedItemIdentity;
    }

    @TestVisible
    private class RetainedDetailCapResolution {
        public Integer sourceDetailLimit;
        public Integer totalRetainedDetailCap;
        public Boolean allCapsAvailable;
        public String limitation;
    }

    public static SecurityObservatoryController.SbsControlEvidenceContext getSbsControlEvidence(
        Id scanId,
        String controlKey
    ) {
        SecurityObservatoryController.SbsControlEvidenceContext context = initialiseContext();

        try {
            if (
                scanId == null ||
                scanId.getSObjectType() != Security_Scan__c.SObjectType
            ) {
                return unavailable(
                    context,
                    'Supporting evidence is unavailable because the selected scan identifier was invalid.'
                );
            }

            String exactControlKey = normaliseInputControlKey(controlKey);
            if (String.isBlank(exactControlKey)) {
                return unavailable(
                    context,
                    'Supporting evidence is unavailable because no retained SBS control key was provided.'
                );
            }

            context.scanNumber = loadScanNumber(scanId);
            if (String.isBlank(context.scanNumber)) {
                return unavailable(
                    context,
                    'Supporting evidence is unavailable because the selected scan was missing or inaccessible.'
                );
            }

            SecuritySbsStampedResolverService.Resolution resolution = SecuritySbsStampedResolverService.resolveForScanId(
                scanId
            );
            SecuritySbsStampedResolverService.OutcomeDescriptor outcome = resolution ==
                null ||
                resolution.outcomesByMetricKey == null
                ? null
                : resolution.outcomesByMetricKey.get(exactControlKey);

            if (
                resolution == null ||
                resolution.resolverStatusKey !=
                SecuritySbsStampedResolverService.STATUS_REGISTRY_AVAILABLE ||
                outcome == null ||
                outcome.control == null ||
                outcome.metricKey != exactControlKey ||
                outcome.resolverStatusKey ==
                SecuritySbsStampedResolverService.OUTCOME_MISSING_FOR_CONTROL
            ) {
                return unavailable(
                    context,
                    'Supporting evidence is unavailable because the requested control could not be resolved from retained selected-scan registry evidence.'
                );
            }

            context.controlKey = sanitiseKey(outcome.metricKey);
            context.controlTitle = sanitiseText(
                outcome.control.controlTitle,
                LABEL_MAX_LENGTH
            );
            context.retainedFamilyKeys = retainedFamilyKeys(
                outcome.control.scannerFamilyKeys
            );
            context.retainedFindingCount = outcome.countValue;

            if (context.retainedFamilyKeys.isEmpty()) {
                return unavailable(
                    context,
                    'Supporting evidence is unavailable because the retained control mapping has no safe scanner-family attribution.'
                );
            }

            RetainedDetailCapResolution capResolution = resolveRetainedDetailCaps(
                context.retainedFamilyKeys
            );
            context.sourceDetailLimit = capResolution.sourceDetailLimit;
            context.limitation = appendLimitation(
                context.limitation,
                capResolution.limitation
            );

            if (Test.isRunningTest() && testForceQueryFailure == true) {
                throw new EvidenceQueryException();
            }

            Set<String> familyKeySet = new Set<String>(
                context.retainedFamilyKeys
            );
            Integer remainingTransactionRows =
                Limits.getLimitQueryRows() -
                Limits.getQueryRows() -
                QUERY_ROW_SAFETY_RESERVE;
            Integer supportingQueryBudget = Math.min(
                POPULATION_QUERY_HARD_LIMIT,
                Math.max(0, remainingTransactionRows)
            );
            if (
                Test.isRunningTest() &&
                testSupportingQueryBudgetOverride != null
            ) {
                supportingQueryBudget = Math.min(
                    POPULATION_QUERY_HARD_LIMIT,
                    Math.max(0, testSupportingQueryBudgetOverride)
                );
            }
            Integer authoritativeCount = context.retainedFindingCount == null
                ? 0
                : Math.max(0, context.retainedFindingCount);
            if (
                remainingTransactionRows >= 2 &&
                authoritativeCount > 0 &&
                !hasAttributedFinding(scanId, familyKeySet) &&
                hasHistoricalUnattributedFinding(scanId)
            ) {
                context.evidenceState = STATE_HISTORICAL_UNAVAILABLE;
                context.limitation = HISTORICAL_LIMITATION;
                return context;
            }
            Integer detailPopulationReservation = capResolution.allCapsAvailable ==
                true
                ? capResolution.totalRetainedDetailCap + 1
                : 0;
            Integer findingPopulationBudget =
                supportingQueryBudget -
                detailPopulationReservation -
                DETAIL_RETURN_LIMIT -
                FINDING_RETURN_LIMIT;
            Boolean canLoadCompleteFindingPopulation =
                findingPopulationBudget > 0 &&
                authoritativeCount < findingPopulationBudget;
            List<Security_Finding__c> findingSeeds = new List<Security_Finding__c>();
            Boolean findingPopulationComplete = false;

            if (canLoadCompleteFindingPopulation) {
                findingSeeds = loadFindingSeeds(
                    scanId,
                    familyKeySet,
                    authoritativeCount + 1
                );
                findingPopulationComplete =
                    findingSeeds.size() == authoritativeCount;

                if (!findingPopulationComplete) {
                    context.limitation = appendLimitation(
                        context.limitation,
                        'The authoritative retained finding count does not match the safely queryable attributed finding population; null or inconsistent attribution was not reconstructed.'
                    );
                }
            } else {
                context.limitation = appendLimitation(
                    context.limitation,
                    'The complete retained finding population cannot be queried within the supporting-evidence hard bound, so no partial finding window is presented as complete.'
                );
            }

            List<Security_Finding__c> selectedFindingSeeds = canLoadCompleteFindingPopulation
                ? fairSelectFindingRows(
                      findingSeeds,
                      context.retainedFamilyKeys,
                      FINDING_RETURN_LIMIT
                  )
                : new List<Security_Finding__c>();
            List<Security_Finding__c> selectedFindings = loadSelectedFindings(
                selectedFindingSeeds
            );
            context.findingRowsTruncated =
                !findingPopulationComplete ||
                findingSeeds.size() > selectedFindingSeeds.size();
            Set<String> returnedFindingKeys = new Set<String>();
            for (Integer index = 0; index < selectedFindings.size(); index++) {
                SecurityObservatoryController.SbsControlEvidenceFindingRow row = buildFindingRow(
                    selectedFindings[index],
                    index
                );
                context.findingRows.add(row);
                if (!String.isBlank(row.findingKey)) {
                    returnedFindingKeys.add(row.findingKey);
                }
            }

            List<Security_Scan_Detail__c> selectedDetails = new List<Security_Scan_Detail__c>();
            Boolean retainedDetailEvidenceSuppressed = false;
            Boolean detailPopulationProvenZero = false;
            if (capResolution.allCapsAvailable == true) {
                if (
                    capResolution.totalRetainedDetailCap + 1 +
                    DETAIL_RETURN_LIMIT > supportingQueryBudget
                ) {
                    context.limitation = appendLimitation(
                        context.limitation,
                        'The complete retained detail population cannot be queried within the supporting-evidence hard bound; affected item count is unavailable.'
                    );
                    context.detailRowsTruncated = true;
                    Boolean retainedDetailExists = probeRetainedDetailExistence(
                        scanId,
                        familyKeySet,
                        remainingTransactionRows
                    );
                    retainedDetailEvidenceSuppressed =
                        retainedDetailExists == true;
                    detailPopulationProvenZero = retainedDetailExists == false;
                } else {
                    List<Security_Scan_Detail__c> detailSeeds = loadDetailIdentitySeeds(
                        scanId,
                        familyKeySet,
                        capResolution.totalRetainedDetailCap + 1
                    );
                    if (
                        detailSeeds.size() >
                        capResolution.totalRetainedDetailCap
                    ) {
                        context.limitation = appendLimitation(
                            context.limitation,
                            'The retained detail population exceeds the source-proven cap; affected item count is unavailable and no incomplete detail total is presented.'
                        );
                        context.detailRowsTruncated = true;
                        retainedDetailEvidenceSuppressed = true;
                    } else {
                        detailPopulationProvenZero = detailSeeds.isEmpty();
                        Set<String> affectedItemIdentities = new Set<String>();
                        for (Security_Scan_Detail__c detail : detailSeeds) {
                            String identity = affectedItemIdentity(detail);
                            if (!String.isBlank(identity)) {
                                affectedItemIdentities.add(identity);
                            }
                        }
                        context.affectedItemCount = affectedItemIdentities.size();

                        List<Security_Scan_Detail__c> deduplicatedDetails = deduplicateDetailPopulation(
                            detailSeeds
                        );
                        List<Security_Scan_Detail__c> selectedDetailSeeds = fairSelectDetailRows(
                            deduplicatedDetails,
                            context.retainedFamilyKeys,
                            DETAIL_RETURN_LIMIT
                        );
                        selectedDetails = loadSelectedDetails(
                            selectedDetailSeeds
                        );
                        context.detailRowsTruncated =
                            deduplicatedDetails.size() >
                            selectedDetailSeeds.size();
                    }
                }
            } else {
                context.affectedItemCount = null;
                context.limitation = appendLimitation(
                    context.limitation,
                    'A complete retained affected-item count is unavailable because at least one retained family has no source-proven detail cap.'
                );
                Boolean retainedDetailExists = probeRetainedDetailExistence(
                    scanId,
                    familyKeySet,
                    remainingTransactionRows
                );
                retainedDetailEvidenceSuppressed = retainedDetailExists == true;
                detailPopulationProvenZero = retainedDetailExists == false;
                context.detailRowsTruncated =
                    retainedDetailExists == true ||
                    retainedDetailExists == null;
            }

            Integer projectedDetailIndex = 0;
            for (Security_Scan_Detail__c detail : selectedDetails) {
                ProjectedDetail projected = buildDetailRow(
                    detail,
                    projectedDetailIndex,
                    returnedFindingKeys
                );
                projectedDetailIndex++;

                if (
                    !String.isBlank(projected.row.findingKey) &&
                    returnedFindingKeys.contains(projected.row.findingKey)
                ) {
                    context.detailRows.add(projected.row);
                } else {
                    context.unlinkedDetailRows.add(projected.row);
                }
            }

            applyEvidenceState(
                context,
                authoritativeCount,
                retainedDetailEvidenceSuppressed,
                detailPopulationProvenZero
            );
            return context;
        } catch (Exception ignoredException) {
            context.findingRows.clear();
            context.detailRows.clear();
            context.unlinkedDetailRows.clear();
            context.affectedItemCount = null;
            return unavailable(
                context,
                'Supporting evidence is unavailable for the selected retained scan. No internal error detail is returned.'
            );
        }
    }

    private static SecurityObservatoryController.SbsControlEvidenceContext initialiseContext() {
        SecurityObservatoryController.SbsControlEvidenceContext context = new SecurityObservatoryController.SbsControlEvidenceContext();
        context.controlKey = null;
        context.retainedFamilyKeys = new List<String>();
        context.retainedFindingCount = null;
        context.affectedItemCount = null;
        context.evidenceState = STATE_UNAVAILABLE;
        context.findingRows = new List<SecurityObservatoryController.SbsControlEvidenceFindingRow>();
        context.detailRows = new List<SecurityObservatoryController.SbsControlEvidenceDetailRow>();
        context.unlinkedDetailRows = new List<SecurityObservatoryController.SbsControlEvidenceDetailRow>();
        context.findingRowsTruncated = false;
        context.detailRowsTruncated = false;
        context.sourceDetailLimit = null;
        return context;
    }

    private static SecurityObservatoryController.SbsControlEvidenceContext unavailable(
        SecurityObservatoryController.SbsControlEvidenceContext context,
        String limitation
    ) {
        context.evidenceState = STATE_UNAVAILABLE;
        context.limitation = sanitiseText(limitation, EVIDENCE_MAX_LENGTH);
        return context;
    }

    private static String loadScanNumber(Id scanId) {
        List<Security_Scan__c> scans = [
            SELECT Name
            FROM Security_Scan__c
            WHERE Id = :scanId
            WITH USER_MODE
            LIMIT 1
        ];
        List<Security_Scan__c> readableScans = (List<Security_Scan__c>) Security.stripInaccessible(
                AccessType.READABLE,
                scans
            )
            .getRecords();
        return readableScans.isEmpty()
            ? null
            : sanitiseText(readableScans[0].Name, LABEL_MAX_LENGTH);
    }

    @TestVisible
    private static RetainedDetailCapResolution resolveRetainedDetailCaps(
        List<String> retainedFamilyKeys
    ) {
        RetainedDetailCapResolution resolution = new RetainedDetailCapResolution();
        resolution.sourceDetailLimit = null;
        resolution.totalRetainedDetailCap = null;
        resolution.allCapsAvailable = false;

        if (retainedFamilyKeys == null || retainedFamilyKeys.isEmpty()) {
            resolution.limitation = 'The retained source cap is unavailable because no retained scanner family was resolved.';
            return resolution;
        }

        Set<Integer> distinctCaps = new Set<Integer>();
        List<String> capDescriptions = new List<String>();
        List<String> unavailableFamilies = new List<String>();
        Integer totalCap = 0;

        for (String retainedFamilyKey : retainedFamilyKeys) {
            String familyKey = normaliseFamilyKey(retainedFamilyKey);
            if (
                String.isBlank(familyKey) ||
                !RETAINED_DETAIL_CAP_BY_FAMILY.containsKey(familyKey)
            ) {
                String safeUnknownKey = sanitiseKey(familyKey);
                unavailableFamilies.add(
                    String.isBlank(safeUnknownKey)
                        ? 'unknown_family'
                        : safeUnknownKey
                );
                continue;
            }

            Integer familyCap = RETAINED_DETAIL_CAP_BY_FAMILY.get(familyKey);
            distinctCaps.add(familyCap);
            totalCap += familyCap;
            capDescriptions.add(familyKey + '=' + String.valueOf(familyCap));
        }

        if (!unavailableFamilies.isEmpty()) {
            for (String unavailableFamily : unavailableFamilies) {
                capDescriptions.add(unavailableFamily + '=unavailable');
            }
            resolution.limitation =
                'The retained source cap is unavailable for one or more scanner families: ' +
                String.join(capDescriptions, ', ') +
                '.';
            return resolution;
        }

        resolution.totalRetainedDetailCap = totalCap;
        resolution.allCapsAvailable = true;
        if (distinctCaps.size() == 1) {
            for (Integer onlyCap : distinctCaps) {
                resolution.sourceDetailLimit = onlyCap;
            }
        } else {
            resolution.limitation =
                'Retained source caps differ by scanner family: ' +
                String.join(capDescriptions, ', ') +
                '.';
        }
        return resolution;
    }

    private static List<Security_Finding__c> loadFindingSeeds(
        Id scanId,
        Set<String> familyKeys,
        Integer queryLimit
    ) {
        List<Security_Finding__c> findings = [
            SELECT
                Id,
                FindingKey__c,
                ScannerFamilyKey__c,
                ObservedAt__c,
                CreatedDate
            FROM Security_Finding__c
            WHERE
                SecurityScan__c = :scanId
                AND ScannerFamilyKey__c IN :familyKeys
            WITH USER_MODE
            ORDER BY
                ScannerFamilyKey__c ASC,
                FindingKey__c ASC NULLS LAST,
                ObservedAt__c ASC NULLS LAST,
                CreatedDate ASC,
                Id ASC
            LIMIT :queryLimit
        ];
        return (List<Security_Finding__c>) Security.stripInaccessible(
                AccessType.READABLE,
                findings
            )
            .getRecords();
    }

    private static List<Security_Finding__c> loadSelectedFindings(
        List<Security_Finding__c> selectedSeeds
    ) {
        if (selectedSeeds == null || selectedSeeds.isEmpty()) {
            return new List<Security_Finding__c>();
        }

        Set<Id> selectedIds = new Set<Id>();
        for (Security_Finding__c seed : selectedSeeds) {
            selectedIds.add(seed.Id);
        }
        List<Security_Finding__c> queriedRows = [
            SELECT
                Id,
                FindingKey__c,
                ScannerFamilyKey__c,
                Title__c,
                Severity__c,
                ObservedAt__c,
                Evidence__c,
                Recommendation__c
            FROM Security_Finding__c
            WHERE Id IN :selectedIds
            WITH USER_MODE
            LIMIT :FINDING_RETURN_LIMIT
        ];
        Map<Id, Security_Finding__c> rowsById = new Map<Id, Security_Finding__c>(
            (List<Security_Finding__c>) Security.stripInaccessible(
                    AccessType.READABLE,
                    queriedRows
                )
                .getRecords()
        );
        List<Security_Finding__c> ordered = new List<Security_Finding__c>();
        for (Security_Finding__c seed : selectedSeeds) {
            Security_Finding__c row = rowsById.get(seed.Id);
            if (row != null) {
                ordered.add(row);
            }
        }
        return ordered;
    }

    private static Boolean hasHistoricalUnattributedFinding(Id scanId) {
        List<Security_Finding__c> historicalFindings = [
            SELECT Id
            FROM Security_Finding__c
            WHERE SecurityScan__c = :scanId AND ScannerFamilyKey__c = NULL
            WITH USER_MODE
            LIMIT 1
        ];
        return !historicalFindings.isEmpty();
    }

    private static Boolean hasAttributedFinding(
        Id scanId,
        Set<String> familyKeys
    ) {
        List<Security_Finding__c> attributedFindings = [
            SELECT Id
            FROM Security_Finding__c
            WHERE
                SecurityScan__c = :scanId
                AND ScannerFamilyKey__c IN :familyKeys
            WITH USER_MODE
            LIMIT 1
        ];
        return !attributedFindings.isEmpty();
    }

    private static List<Security_Scan_Detail__c> loadDetailIdentitySeeds(
        Id scanId,
        Set<String> familyKeys,
        Integer queryLimit
    ) {
        Set<String> bookkeepingDetailTypes = SecurityScannerFamilyAttributionService.getBookkeepingDetailTypes();
        List<Security_Scan_Detail__c> details = [
            SELECT
                Id,
                DetailKey__c,
                FindingKey__c,
                ScannerFamilyKey__c,
                Evidence_Type__c,
                DetailType__c,
                Section__c,
                SubjectName__c,
                SubjectUsername__c,
                SubjectUser__c,
                ProfileName__c,
                UserType__c,
                UserActive__c,
                LoginType__c,
                ApiType__c,
                SourceObjectApiName__c,
                SourceRecordId__c,
                SourceRecordName__c,
                Source_Org__c,
                Status__c,
                RiskLevel__c,
                Application__c,
                LastObservedAt__c,
                Evidence__c,
                Recommendation__c,
                SBS_Coverage_Status__c,
                SensitiveDataRedacted__c,
                CreatedDate
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND ScannerFamilyKey__c IN :familyKeys
                AND (DetailType__c = NULL
                OR (DetailType__c NOT IN :bookkeepingDetailTypes
                AND DetailType__c != 'Source Coverage Check'))
            WITH USER_MODE
            ORDER BY
                ScannerFamilyKey__c ASC,
                DetailKey__c ASC NULLS LAST,
                FindingKey__c ASC NULLS LAST,
                LastObservedAt__c ASC NULLS LAST,
                CreatedDate ASC,
                Id ASC
            LIMIT :queryLimit
        ];
        List<Security_Scan_Detail__c> readableDetails = (List<Security_Scan_Detail__c>) Security.stripInaccessible(
                AccessType.READABLE,
                details
            )
            .getRecords();
        List<Security_Scan_Detail__c> evidenceDetails = new List<Security_Scan_Detail__c>();
        for (Security_Scan_Detail__c detail : readableDetails) {
            if (
                !SecurityScannerFamilyAttributionService.isBookkeepingDetailType(
                    detail.DetailType__c
                ) && detail.DetailType__c != 'Source Coverage Check'
            ) {
                evidenceDetails.add(detail);
            }
        }
        return evidenceDetails;
    }

    private static List<Security_Scan_Detail__c> loadSelectedDetails(
        List<Security_Scan_Detail__c> selectedSeeds
    ) {
        if (selectedSeeds == null || selectedSeeds.isEmpty()) {
            return new List<Security_Scan_Detail__c>();
        }

        Set<Id> selectedIds = new Set<Id>();
        for (Security_Scan_Detail__c seed : selectedSeeds) {
            selectedIds.add(seed.Id);
        }
        Set<String> bookkeepingDetailTypes = SecurityScannerFamilyAttributionService.getBookkeepingDetailTypes();
        List<Security_Scan_Detail__c> queriedRows = [
            SELECT
                Id,
                DetailKey__c,
                FindingKey__c,
                ScannerFamilyKey__c,
                Evidence_Type__c,
                DetailType__c,
                Section__c,
                SubjectName__c,
                SubjectUsername__c,
                SubjectUser__c,
                ProfileName__c,
                UserType__c,
                UserActive__c,
                LoginType__c,
                ApiType__c,
                SourceObjectApiName__c,
                SourceRecordId__c,
                SourceRecordName__c,
                Source_Org__c,
                Status__c,
                RiskLevel__c,
                LastObservedAt__c,
                Evidence__c,
                Recommendation__c,
                Application__c,
                SBS_Coverage_Status__c,
                SensitiveDataRedacted__c
            FROM Security_Scan_Detail__c
            WHERE
                Id IN :selectedIds
                AND (DetailType__c = NULL
                OR (DetailType__c NOT IN :bookkeepingDetailTypes
                AND DetailType__c != 'Source Coverage Check'))
            WITH USER_MODE
            LIMIT :DETAIL_RETURN_LIMIT
        ];
        Map<Id, Security_Scan_Detail__c> rowsById = new Map<Id, Security_Scan_Detail__c>(
            (List<Security_Scan_Detail__c>) Security.stripInaccessible(
                    AccessType.READABLE,
                    queriedRows
                )
                .getRecords()
        );
        List<Security_Scan_Detail__c> ordered = new List<Security_Scan_Detail__c>();
        for (Security_Scan_Detail__c seed : selectedSeeds) {
            Security_Scan_Detail__c row = rowsById.get(seed.Id);
            if (
                row != null &&
                !SecurityScannerFamilyAttributionService.isBookkeepingDetailType(
                    row.DetailType__c
                ) &&
                row.DetailType__c != 'Source Coverage Check'
            ) {
                ordered.add(row);
            }
        }
        return ordered;
    }

    private static Boolean probeRetainedDetailExistence(
        Id scanId,
        Set<String> familyKeys,
        Integer remainingTransactionRows
    ) {
        if (
            remainingTransactionRows == null ||
            remainingTransactionRows < 1 ||
            Limits.getQueries() >= Limits.getLimitQueries()
        ) {
            return null;
        }
        return !loadDetailIdentitySeeds(scanId, familyKeys, 1).isEmpty();
    }

    @TestVisible
    private static List<Security_Finding__c> fairSelectFindingRows(
        List<Security_Finding__c> orderedRows,
        List<String> orderedFamilyKeys,
        Integer rowLimit
    ) {
        Map<String, List<Security_Finding__c>> rowsByFamily = new Map<String, List<Security_Finding__c>>();
        for (String familyKey : orderedFamilyKeys) {
            rowsByFamily.put(familyKey, new List<Security_Finding__c>());
        }
        if (orderedRows != null) {
            for (Security_Finding__c row : orderedRows) {
                String familyKey = normaliseFamilyKey(row.ScannerFamilyKey__c);
                if (rowsByFamily.containsKey(familyKey)) {
                    rowsByFamily.get(familyKey).add(row);
                }
            }
        }

        List<Security_Finding__c> selected = new List<Security_Finding__c>();
        Map<String, Integer> positions = initialiseFamilyPositions(
            orderedFamilyKeys
        );
        Integer safeLimit = normaliseReturnLimit(rowLimit);
        Boolean addedRow = true;
        while (selected.size() < safeLimit && addedRow) {
            addedRow = false;
            for (String familyKey : orderedFamilyKeys) {
                Integer position = positions.get(familyKey);
                List<Security_Finding__c> familyRows = rowsByFamily.get(
                    familyKey
                );
                if (
                    selected.size() < safeLimit &&
                    position < familyRows.size()
                ) {
                    selected.add(familyRows[position]);
                    positions.put(familyKey, position + 1);
                    addedRow = true;
                }
            }
        }
        return selected;
    }

    private static List<Security_Scan_Detail__c> deduplicateDetailPopulation(
        List<Security_Scan_Detail__c> orderedDetails
    ) {
        List<Security_Scan_Detail__c> survivors = new List<Security_Scan_Detail__c>();
        Map<String, Integer> survivorIndexByKey = new Map<String, Integer>();
        if (orderedDetails == null) {
            return survivors;
        }
        for (Security_Scan_Detail__c detail : orderedDetails) {
            String semanticKey = projectedDetailIdentity(detail);
            if (!survivorIndexByKey.containsKey(semanticKey)) {
                survivorIndexByKey.put(semanticKey, survivors.size());
                survivors.add(detail);
                continue;
            }

            Integer survivorIndex = survivorIndexByKey.get(semanticKey);
            Security_Scan_Detail__c existing = survivors[survivorIndex];
            if (
                !String.isBlank(detail.FindingKey__c) &&
                String.isBlank(existing.FindingKey__c)
            ) {
                survivors[survivorIndex] = detail;
            }
        }
        return survivors;
    }

    @TestVisible
    private static String projectedDetailIdentity(
        Security_Scan_Detail__c detail
    ) {
        SecurityObservatoryController.SbsControlEvidenceDetailRow row = projectDetailRow(
            detail
        );
        List<String> parts = new List<String>();
        addSemanticKeyPart(
            parts,
            detail == null
                ? null
                : normaliseFamilyKey(detail.ScannerFamilyKey__c)
        );
        addSemanticKeyPart(parts, row.evidenceType);
        addSemanticKeyPart(parts, row.affectedItem);
        addSemanticKeyPart(parts, row.username);
        addSemanticKeyPart(parts, row.profileName);
        addSemanticKeyPart(parts, row.userType);
        addSemanticKeyPart(parts, row.activeState);
        addSemanticKeyPart(parts, row.permissionSource);
        addSemanticKeyPart(parts, row.sourceType);
        addSemanticKeyPart(parts, row.severityOrStatus);
        addSemanticKeyPart(
            parts,
            row.observedDate == null
                ? null
                : row.observedDate.formatGMT('yyyy-MM-dd\'T\'HH:mm:ss.SSS\'Z\'')
        );
        addSemanticKeyPart(parts, row.sanitisedEvidence);
        return EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(String.join(parts, ''))
            )
        );
    }

    private static void addSemanticKeyPart(List<String> parts, String value) {
        String safeValue = value == null ? '' : value;
        parts.add(String.valueOf(safeValue.length()) + ':' + safeValue);
    }

    @TestVisible
    private static List<Security_Scan_Detail__c> fairSelectDetailRows(
        List<Security_Scan_Detail__c> orderedRows,
        List<String> orderedFamilyKeys,
        Integer rowLimit
    ) {
        Map<String, List<Security_Scan_Detail__c>> rowsByFamily = new Map<String, List<Security_Scan_Detail__c>>();
        for (String familyKey : orderedFamilyKeys) {
            rowsByFamily.put(familyKey, new List<Security_Scan_Detail__c>());
        }
        if (orderedRows != null) {
            for (Security_Scan_Detail__c row : orderedRows) {
                String familyKey = normaliseFamilyKey(row.ScannerFamilyKey__c);
                if (rowsByFamily.containsKey(familyKey)) {
                    rowsByFamily.get(familyKey).add(row);
                }
            }
        }

        List<Security_Scan_Detail__c> selected = new List<Security_Scan_Detail__c>();
        Map<String, Integer> positions = initialiseFamilyPositions(
            orderedFamilyKeys
        );
        Integer safeLimit = normaliseReturnLimit(rowLimit);
        Boolean addedRow = true;
        while (selected.size() < safeLimit && addedRow) {
            addedRow = false;
            for (String familyKey : orderedFamilyKeys) {
                Integer position = positions.get(familyKey);
                List<Security_Scan_Detail__c> familyRows = rowsByFamily.get(
                    familyKey
                );
                if (
                    selected.size() < safeLimit &&
                    position < familyRows.size()
                ) {
                    selected.add(familyRows[position]);
                    positions.put(familyKey, position + 1);
                    addedRow = true;
                }
            }
        }
        return selected;
    }

    private static Map<String, Integer> initialiseFamilyPositions(
        List<String> orderedFamilyKeys
    ) {
        Map<String, Integer> positions = new Map<String, Integer>();
        if (orderedFamilyKeys != null) {
            for (String familyKey : orderedFamilyKeys) {
                positions.put(familyKey, 0);
            }
        }
        return positions;
    }

    private static Integer normaliseReturnLimit(Integer rowLimit) {
        return rowLimit == null || rowLimit < 0 ? 0 : rowLimit;
    }

    private static SecurityObservatoryController.SbsControlEvidenceFindingRow buildFindingRow(
        Security_Finding__c finding,
        Integer rowIndex
    ) {
        SecurityObservatoryController.SbsControlEvidenceFindingRow row = new SecurityObservatoryController.SbsControlEvidenceFindingRow();
        row.findingKey = sanitiseKey(finding.FindingKey__c);
        if (String.isBlank(row.findingKey)) {
            row.findingKey = 'unkeyed-finding-' + String.valueOf(rowIndex + 1);
        }
        row.attributedFamilyKey = normaliseFamilyKey(
            finding.ScannerFamilyKey__c
        );
        row.title = sanitiseText(finding.Title__c, LABEL_MAX_LENGTH);
        row.severity = sanitiseText(finding.Severity__c, LABEL_MAX_LENGTH);
        row.observedDate = finding.ObservedAt__c;
        row.sanitisedEvidence = sanitiseText(
            finding.Evidence__c,
            EVIDENCE_MAX_LENGTH
        );
        row.recommendation = sanitiseText(
            finding.Recommendation__c,
            RECOMMENDATION_MAX_LENGTH
        );
        return row;
    }

    private static ProjectedDetail buildDetailRow(
        Security_Scan_Detail__c detail,
        Integer rowIndex,
        Set<String> returnedFindingKeys
    ) {
        ProjectedDetail projected = new ProjectedDetail();
        SecurityObservatoryController.SbsControlEvidenceDetailRow row = projectDetailRow(
            detail
        );
        row.detailKey = sanitiseKey(detail.DetailKey__c);
        if (String.isBlank(row.detailKey)) {
            row.detailKey = 'unkeyed-detail-' + String.valueOf(rowIndex + 1);
        }

        if (String.isBlank(row.findingKey)) {
            row.limitation =
                'Attributed to ' +
                row.attributedFamilyKey +
                ', not to a specific rule.';
        } else if (!returnedFindingKeys.contains(row.findingKey)) {
            row.limitation = 'The retained finding is outside the bounded finding window or is not available for this scan.';
        }

        projected.row = row;
        projected.affectedItemIdentity = affectedItemIdentity(detail);
        return projected;
    }

    private static SecurityObservatoryController.SbsControlEvidenceDetailRow projectDetailRow(
        Security_Scan_Detail__c detail
    ) {
        SecurityObservatoryController.SbsControlEvidenceDetailRow row = new SecurityObservatoryController.SbsControlEvidenceDetailRow();
        row.findingKey = sanitiseKey(detail.FindingKey__c);
        row.attributedFamilyKey = normaliseFamilyKey(
            detail.ScannerFamilyKey__c
        );
        row.evidenceType = sanitiseText(
            firstNonBlank(detail.Evidence_Type__c, detail.DetailType__c),
            LABEL_MAX_LENGTH
        );
        row.affectedItem = sanitiseAffectedItem(detail);
        row.username = sanitiseUsername(
            resolveActualUsername(detail),
            LABEL_MAX_LENGTH
        );
        row.profileName = sanitiseText(detail.ProfileName__c, LABEL_MAX_LENGTH);
        row.userType = sanitiseText(detail.UserType__c, LABEL_MAX_LENGTH);
        row.activeState = detail.UserActive__c == null
            ? null
            : (detail.UserActive__c ? 'Active' : 'Inactive');
        row.permissionSource = sanitiseText(
            resolvePermissionSource(detail),
            LABEL_MAX_LENGTH
        );
        row.sourceType = sanitiseText(
            detail.SourceObjectApiName__c,
            LABEL_MAX_LENGTH
        );
        row.severityOrStatus = sanitiseText(
            firstNonBlank(detail.RiskLevel__c, detail.Status__c),
            LABEL_MAX_LENGTH
        );
        row.observedDate = detail.LastObservedAt__c;
        row.sanitisedEvidence = sanitiseText(
            detail.Evidence__c,
            EVIDENCE_MAX_LENGTH
        );
        return row;
    }

    private static void applyEvidenceState(
        SecurityObservatoryController.SbsControlEvidenceContext context,
        Integer authoritativeCount,
        Boolean retainedDetailEvidenceSuppressed,
        Boolean detailPopulationProvenZero
    ) {
        Integer returnedDetailCount =
            context.detailRows.size() + context.unlinkedDetailRows.size();
        if (returnedDetailCount == 0) {
            context.evidenceState = STATE_AGGREGATE_ONLY;
            if (retainedDetailEvidenceSuppressed == true) {
                context.limitation = appendLimitation(
                    context.limitation,
                    'Retained detail evidence exists but could not be safely bounded or returned for this request.'
                );
            } else if (detailPopulationProvenZero == true) {
                context.limitation = appendLimitation(
                    context.limitation,
                    context.findingRows.isEmpty()
                        ? 'No safe item-level details were retained for the selected control. Zero returned detail rows must not be interpreted as no risk.'
                        : 'Retained findings are available, but this scanner family retained no safe item-level details for the selected control.'
                );
            } else {
                context.limitation = appendLimitation(
                    context.limitation,
                    'The retained item-level detail population could not be safely established or returned for this request.'
                );
            }
            return;
        }

        context.limitation = appendLimitation(
            context.limitation,
            limitationForControl(context.controlKey)
        );
        Boolean countMismatch =
            context.findingRowsTruncated != true &&
            authoritativeCount != context.findingRows.size();
        if (
            !String.isBlank(context.limitation) ||
            context.findingRowsTruncated == true ||
            context.detailRowsTruncated == true ||
            countMismatch
        ) {
            context.evidenceState = STATE_PARTIALLY_AVAILABLE;
            if (
                context.findingRowsTruncated == true ||
                context.detailRowsTruncated == true
            ) {
                context.limitation = appendLimitation(
                    context.limitation,
                    'Returned rows are a deterministic bounded subset of the retained evidence.'
                );
            }
            if (countMismatch) {
                context.limitation = appendLimitation(
                    context.limitation,
                    'The authoritative retained finding count exceeds the safely returned attributed finding rows; null historical attribution was not reconstructed.'
                );
            }
            return;
        }

        context.evidenceState = STATE_AVAILABLE;
        context.limitation = null;
    }

    private static String limitationForControl(String controlKey) {
        if (controlKey == 'SBS-ACS-007') {
            return ACS_007_LIMITATION;
        }
        if (controlKey == 'SBS-ACS-008') {
            return ACS_008_LIMITATION;
        }
        if (controlKey == 'SBS-OAUTH-001') {
            return OAUTH_001_LIMITATION;
        }
        return null;
    }

    private static List<String> retainedFamilyKeys(List<String> rawFamilyKeys) {
        List<String> familyKeys = new List<String>();
        Set<String> seen = new Set<String>();
        if (rawFamilyKeys == null) {
            return familyKeys;
        }
        for (String rawFamilyKey : rawFamilyKeys) {
            String familyKey = normaliseFamilyKey(rawFamilyKey);
            if (!String.isBlank(familyKey) && !seen.contains(familyKey)) {
                seen.add(familyKey);
                familyKeys.add(familyKey);
            }
        }
        return familyKeys;
    }

    private static String sanitiseAffectedItem(Security_Scan_Detail__c detail) {
        String namedItem = firstNonBlank(
            detail.SubjectName__c,
            detail.SourceRecordName__c
        );
        if (!String.isBlank(namedItem)) {
            return sanitiseText(namedItem, LABEL_MAX_LENGTH);
        }

        String actualUsername = resolveActualUsername(detail);
        if (!String.isBlank(actualUsername)) {
            return sanitiseUsername(actualUsername, LABEL_MAX_LENGTH);
        }

        return sanitiseText(
            firstNonBlank(
                firstNonBlank(detail.Application__c, detail.ProfileName__c),
                firstNonBlank(detail.DetailType__c, 'Retained evidence item')
            ),
            LABEL_MAX_LENGTH
        );
    }

    private static String resolveActualUsername(
        Security_Scan_Detail__c detail
    ) {
        String username = detail.SubjectUsername__c;
        if (String.isBlank(username)) {
            return null;
        }

        String sourceType = normaliseModelValue(detail.SourceObjectApiName__c);
        Boolean userShaped =
            !String.isBlank(detail.ProfileName__c) ||
            !String.isBlank(detail.UserType__c) ||
            sourceType == 'user' ||
            sourceType == 'oauthtoken' ||
            sourceType == 'setupaudittrail' ||
            sourceType == 'permissionsetassignment';
        String lowerUsername = username.trim().toLowerCase();
        if (
            !userShaped ||
            lowerUsername.startsWith('http:') ||
            lowerUsername.startsWith('https:') ||
            lowerUsername.contains('/[redacted]') ||
            lowerUsername == 'source coverage'
        ) {
            return null;
        }
        return username;
    }

    private static String resolvePermissionSource(
        Security_Scan_Detail__c detail
    ) {
        String familyKey = normaliseFamilyKey(detail.ScannerFamilyKey__c);
        if (familyKey == 'api_access') {
            return firstNonBlank(detail.ApiType__c, detail.LoginType__c);
        }
        if (
            familyKey == 'permission_risk' ||
            familyKey == 'data_exfiltration'
        ) {
            return detail.LoginType__c;
        }
        return null;
    }

    /*
     * affectedItemCount uses the complete source-bounded retained detail
     * population, not the 200-row response panel. Identity precedence is
     * deterministic and uses only safe retained fields: actual username;
     * source type plus source record name; subject name; application; then
     * DetailKey__c. A username is global across families so one affected user
     * is counted once, while non-user labels include family key so unrelated
     * scanner items are not conflated. Detail response deduplication remains
     * separate and uses projected DTO semantic identity before fair selection.
     */
    @TestVisible
    private static String affectedItemIdentity(Security_Scan_Detail__c detail) {
        String familyKey = normaliseFamilyKey(detail.ScannerFamilyKey__c);
        String username = resolveActualUsername(detail);
        if (!String.isBlank(username)) {
            return 'user|' + normaliseUsernameIdentity(username);
        }

        String sourceType = normaliseIdentityValue(
            detail.SourceObjectApiName__c
        );
        String sourceName = normaliseIdentityValue(detail.SourceRecordName__c);
        if (!String.isBlank(sourceName)) {
            return familyKey + '|source|' + sourceType + '|' + sourceName;
        }

        String subjectName = normaliseIdentityValue(detail.SubjectName__c);
        if (!String.isBlank(subjectName)) {
            return familyKey + '|subject|' + subjectName;
        }

        String application = normaliseIdentityValue(detail.Application__c);
        if (!String.isBlank(application)) {
            return familyKey + '|application|' + application;
        }

        String detailKey = normaliseIdentityValue(detail.DetailKey__c);
        return String.isBlank(detailKey)
            ? null
            : familyKey + '|detail|' + detailKey;
    }

    private static String normaliseInputControlKey(String value) {
        if (String.isBlank(value)) {
            return null;
        }
        String trimmed = value.trim();
        return trimmed.length() > KEY_MAX_LENGTH ? null : trimmed;
    }

    private static String normaliseFamilyKey(String value) {
        if (String.isBlank(value)) {
            return null;
        }
        String normalised = value
            .trim()
            .toLowerCase()
            .replaceAll('[^a-z0-9_]+', '_')
            .replaceAll('^_+|_+$', '');
        return normalised.length() > 40
            ? normalised.substring(0, 40)
            : normalised;
    }

    private static String normaliseRetainedKey(String value) {
        return String.isBlank(value) ? null : value.trim();
    }

    private static String normaliseModelValue(String value) {
        return String.isBlank(value)
            ? null
            : value.trim().toLowerCase().replaceAll('[^a-z0-9]+', '');
    }

    private static String normaliseIdentityValue(String value) {
        String safeValue = sanitiseText(value, LABEL_MAX_LENGTH);
        return String.isBlank(safeValue)
            ? null
            : safeValue.trim().toLowerCase().replaceAll('\\s+', ' ');
    }

    private static String normaliseUsernameIdentity(String value) {
        String safeValue = sanitiseUsername(value, LABEL_MAX_LENGTH);
        return String.isBlank(safeValue)
            ? null
            : safeValue.trim().toLowerCase().replaceAll('\\s+', ' ');
    }

    private static String sanitiseKey(String value) {
        return sanitiseText(value, KEY_MAX_LENGTH);
    }

    @TestVisible
    private static String sanitiseText(String value, Integer maxLength) {
        return sanitiseSensitiveText(value, maxLength, true);
    }

    @TestVisible
    private static String sanitiseUsername(String value, Integer maxLength) {
        if (String.isBlank(value) || isUrlShaped(value)) {
            return null;
        }
        return sanitiseSensitiveText(value, maxLength, false);
    }

    private static String sanitiseSensitiveText(
        String value,
        Integer maxLength,
        Boolean redactSalesforceIds
    ) {
        if (String.isBlank(value)) {
            return null;
        }

        String safeValue = value.trim();
        safeValue = sanitiseBareUrl(safeValue);
        safeValue = safeValue.replaceAll(
            '(?is)-+BEGIN [A-Z0-9 ]+-+.*?-+END [A-Z0-9 ]+-+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)\\bbearer\\s+[^\\s,;]+',
            'Bearer [redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)(authorization|access[_ -]?token|refresh[_ -]?token|session[_ -]?id|sessionid|client[_ -]?secret|consumer[_ -]?secret|password|private[_ -]?key|certificate[_ -]?body|callback(?:url)?)\\s*[:=]\\s*[^,;\\r\\n]+',
            '$1=[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)\\b(authorization|bearer|access[_ -]?token|refresh[_ -]?token|session[_ -]?id|sessionid|client[_ -]?secret|consumer[_ -]?secret|private[_ -]?key|certificate[_ -]?body|raw[_ -]?ip)\\b',
            '[redacted]'
        );
        // IP handling belongs to the shared value-level grammar below.
        if (redactSalesforceIds == true) {
            safeValue = safeValue.replaceAll(
                '(?i)(^|[^A-Za-z0-9])[A-Za-z0-9]{15}(?:[A-Za-z0-9]{3})?(?=$|[^A-Za-z0-9])',
                '$1[redacted]'
            );
        }

        safeValue = SecurityIpAddressSanitizer.redact(safeValue);
        Integer bound = maxLength == null ||
            maxLength < 1
            ? LABEL_MAX_LENGTH
            : maxLength;
        return safeValue.length() > bound
            ? safeValue.substring(0, bound)
            : safeValue;
    }

    private static Boolean isUrlShaped(String value) {
        if (String.isBlank(value)) {
            return false;
        }
        String lowerValue = value.trim().toLowerCase();
        return lowerValue.startsWith('http://') ||
            lowerValue.startsWith('https://');
    }

    private static String sanitiseBareUrl(String value) {
        if (!isUrlShaped(value)) {
            return value;
        }

        Matcher matcher = Pattern.compile(
                '(?i)^(https?)://(\\[[0-9a-f:.]+\\]|[^/:?#\\s]+)(:\\d{1,5})?([/?#].*)?$'
            )
            .matcher(value);
        if (!matcher.matches()) {
            return value.toLowerCase().startsWith('https://')
                ? 'https://[redacted]/[redacted]'
                : 'http://[redacted]/[redacted]';
        }

        String safeOrigin =
            matcher.group(1) +
            '://' +
            matcher.group(2) +
            (matcher.group(3) == null ? '' : matcher.group(3));
        return String.isBlank(matcher.group(4))
            ? safeOrigin
            : safeOrigin + '/[redacted]';
    }

    private static String appendLimitation(String existing, String addition) {
        if (String.isBlank(existing)) {
            return addition;
        }
        return existing + ' ' + addition;
    }

    private static String firstNonBlank(String first, String second) {
        return !String.isBlank(first) ? first : second;
    }
}
