public inherited sharing class SecurityRetainedScanHistoryService {
    private static final String REASON_SOURCE_VISIBILITY_LIMITED = 'source_visibility_limited';
    private static final String REASON_CAPACITY_TRUNCATED = 'capacity_truncated';
    private static final Integer MAX_RETAINED_SCANS = 10;
    private static final Integer QUERY_LIMIT = 50000;
    private static final String PRINCIPAL_UNAUTHENTICATED_STATUS = 'PrincipalUnauthenticated';
    private static final String SITE_TOTAL_METRIC_KEY = 'site.total_count';
    private static final String NETWORK_TOTAL_METRIC_KEY = 'experiencecloud.network_count';
    private static final Set<String> SITE_METRIC_KEYS = new Set<String>{
        SITE_TOTAL_METRIC_KEY,
        'site.active_count',
        'site.inactive_count',
        'site.public_exposure_count'
    };
    private static final Set<String> SITE_EXPLANATION_METRIC_KEYS = new Set<String>{
        SITE_TOTAL_METRIC_KEY,
        'site.active_count',
        'site.inactive_count',
        'site.public_exposure_count',
        NETWORK_TOTAL_METRIC_KEY
    };
    private static final Set<String> RETAINED_SCAN_STATUSES = new Set<String>{
        'Completed',
        'Completed With Warnings',
        'Failed',
        'Error'
    };

    public class RetainedScanHistoryResponse {
        @AuraEnabled
        public List<RetainedScanRow> scans = new List<RetainedScanRow>();
    }

    private class RetainedSiteEvidence {
        Boolean siteMetricReturned = false;
        Boolean siteTotalRowReturned = false;
        Decimal siteTotalValue;
        Boolean networkTotalRowReturned = false;
        Decimal networkTotalValue;
    }

    public class RetainedScanRow {
        @AuraEnabled
        public String scanNumber;
        @AuraEnabled
        public Datetime scannedAt;
        @AuraEnabled
        public String evidenceLevel;
        @AuraEnabled
        public String execution;
        @AuraEnabled
        public String evidenceHealth;
        @AuraEnabled
        public String familySummary;
        @AuraEnabled
        public List<FamilyExplanation> families = new List<FamilyExplanation>();
    }

    public class FamilyExplanation {
        @AuraEnabled
        public String familyLabel;
        @AuraEnabled
        public String result;
        @AuraEnabled
        public String why;
        @AuraEnabled
        public String nextAction;
        @AuraEnabled
        public String presentationGroup;
    }

    public static RetainedScanHistoryResponse getRetainedScanHistory() {
        RetainedScanHistoryResponse response = new RetainedScanHistoryResponse();
        String localOrgId = UserInfo.getOrganizationId();
        List<Security_Scan__c> scans = [
            SELECT
                Id,
                Name,
                ScanStatus__c,
                ScanDate__c,
                StartedAt__c,
                CompletedAt__c,
                EffectiveEvidenceLevel__c,
                Source_Org__c,
                CreatedDate
            FROM Security_Scan__c
            WHERE
                SourceOrgId__c = :localOrgId
                AND ScanStatus__c IN :RETAINED_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY StartedAt__c DESC NULLS LAST, CreatedDate DESC
            LIMIT :MAX_RETAINED_SCANS
        ];
        if (scans.isEmpty()) {
            return response;
        }

        Set<Id> scanIds = new Map<Id, Security_Scan__c>(scans).keySet();
        Set<Id> sourceOrgIds = new Set<Id>();
        for (Security_Scan__c scan : scans) {
            if (scan.Source_Org__c != null) {
                sourceOrgIds.add(scan.Source_Org__c);
            }
        }
        Map<Id, List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>> statusesByScanId = new Map<Id, List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scanIds
            )
        ) {
            if (!statusesByScanId.containsKey(status.scanId)) {
                statusesByScanId.put(
                    status.scanId,
                    new List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>()
                );
            }
            statusesByScanId.get(status.scanId).add(status);
        }

        Map<Id, Set<String>> principalUnauthenticatedFamiliesByScanId = loadPrincipalUnauthenticatedFamilies(
            scanIds
        );
        Map<Id, RetainedSiteEvidence> siteEvidenceByScanId = loadSiteEvidence(
            scanIds,
            sourceOrgIds
        );
        for (Security_Scan__c scan : scans) {
            List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses = statusesByScanId.containsKey(
                    scan.Id
                )
                ? statusesByScanId.get(scan.Id)
                : new List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>();
            response.scans.add(
                buildScanRow(
                    scan,
                    statuses,
                    principalUnauthenticatedFamiliesByScanId.get(scan.Id),
                    siteEvidenceByScanId.get(scan.Id)
                )
            );
        }
        return response;
    }

    private static RetainedScanRow buildScanRow(
        Security_Scan__c scan,
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses,
        Set<String> principalUnauthenticatedFamilies,
        RetainedSiteEvidence siteEvidence
    ) {
        RetainedScanRow row = new RetainedScanRow();
        row.scanNumber = String.isBlank(scan.Name) ? 'Scan' : scan.Name;
        row.scannedAt = scan.StartedAt__c == null
            ? (scan.CompletedAt__c == null
                  ? scan.CreatedDate
                  : scan.CompletedAt__c)
            : scan.StartedAt__c;
        row.evidenceLevel = displayEvidenceLevel(
            scan.EffectiveEvidenceLevel__c
        );
        row.execution = displayExecution(scan.ScanStatus__c);

        SecurityScannerFamilyEvidenceService.FamilyEvidenceSummary summary = SecurityScannerFamilyEvidenceService.summariseFamilyStatuses(
            statuses,
            scan.ScanStatus__c
        );
        row.evidenceHealth = summary.evidenceHealthLabel;
        row.familySummary = summary.familySummaryLabel;
        row.families = buildOrderedFamilyExplanations(
            statuses,
            principalUnauthenticatedFamilies,
            siteEvidence
        );
        return row;
    }

    private static List<FamilyExplanation> buildOrderedFamilyExplanations(
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses,
        Set<String> principalUnauthenticatedFamilies,
        RetainedSiteEvidence siteEvidence
    ) {
        List<FamilyExplanation> attention = new List<FamilyExplanation>();
        List<FamilyExplanation> caveats = new List<FamilyExplanation>();
        List<FamilyExplanation> normal = new List<FamilyExplanation>();

        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : statuses ==
                null
                ? new List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>()
                : statuses
        ) {
            if (
                status.familyKey == 'delegated_admin' &&
                status.expectedForScan != true
            ) {
                continue;
            }
            Boolean principalUnauthenticated =
                principalUnauthenticatedFamilies != null &&
                principalUnauthenticatedFamilies.contains(status.familyKey);
            FamilyExplanation explanation = buildFamilyExplanation(
                status,
                principalUnauthenticated,
                siteEvidence
            );
            Integer priority = status.familyKey == 'delegated_admin' &&
                status.evidenceState != SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR
                ? 2
                : SecurityScannerFamilyEvidenceService.getPresentationPriority(
                      status.evidenceState
                  );
            if (priority == 0) {
                attention.add(explanation);
            } else if (priority == 1) {
                caveats.add(explanation);
            } else {
                normal.add(explanation);
            }
        }

        attention.addAll(caveats);
        attention.addAll(normal);
        return attention;
    }

    private static FamilyExplanation buildFamilyExplanation(
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status,
        Boolean principalUnauthenticated,
        RetainedSiteEvidence siteEvidence
    ) {
        FamilyExplanation explanation = new FamilyExplanation();
        explanation.familyLabel = SecurityScannerFamilyEvidenceService.getFamilyLabel(
            status.familyKey
        );
        if (String.isBlank(explanation.familyLabel)) {
            explanation.familyLabel = 'Scanner family';
        }
        Integer priority = status.familyKey == 'delegated_admin' &&
            status.evidenceState != SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR
            ? 2
            : SecurityScannerFamilyEvidenceService.getPresentationPriority(
                  status.evidenceState
              );
        explanation.presentationGroup = priority == 0
            ? 'attention'
            : (priority == 1 ? 'caveat' : 'normal');

        if (principalUnauthenticated == true) {
            explanation.result = 'Not assessed';
            explanation.why = 'The Observatory self-callout was not authenticated during this scan.';
            explanation.nextAction = 'Re-authenticate the principal, verify the Tooling connection, then rerun.';
            return explanation;
        }

        if (status.safeReasonCode == 'source_not_exposed') {
            Boolean siteEvidenceReturned =
                siteEvidence != null &&
                siteEvidence.siteMetricReturned == true;
            explanation.result = siteEvidenceReturned
                ? 'Evidence returned with caveat'
                : 'Not assessed';
            explanation.why = siteEvidenceReturned
                ? buildSiteEvidenceSummary(siteEvidence) +
                  ' Salesforce did not expose the Experience Cloud Network source to this Apex runtime at scan time.'
                : 'Salesforce did not expose the Experience Cloud Network source to this Apex runtime at scan time, so Network inventory was not assessed. This is not a zero result or a scan failure.';
            explanation.nextAction = 'No scanner action is required. Review feature availability in Salesforce Setup if this source is expected.';
            return explanation;
        }

        if (
            status.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_OBSERVED
        ) {
            explanation.result = 'Evidence returned';
            explanation.why = status.safeReasonCode ==
                REASON_SOURCE_VISIBILITY_LIMITED
                ? 'The scanner returned evidence successfully. Scope: records visible to the scanning user.'
                : status.safeReasonCode ==
                      SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
                      ? 'Usable summary evidence was retained; detailed rows were limited by the selected evidence level.'
                      : 'The scanner retained one or more observed metrics for this family.';
            explanation.nextAction = 'Review the retained family evidence and any findings that need attention.';
        } else if (
            status.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED
        ) {
            explanation.result = 'Zero observed';
            explanation.why = status.safeReasonCode ==
                REASON_SOURCE_VISIBILITY_LIMITED
                ? 'The scanner completed successfully and observed zero matching records. Scope: records visible to the scanning user.'
                : status.familyKey == 'site_exposure' &&
                      hasZeroSiteAndExperienceEvidence(siteEvidence)
                      ? 'Salesforce Sites were assessed and zero Sites were observed. Experience Cloud site inventory also returned zero sites.'
                      : 'The scanner completed the supported source query and retained a zero count.';
            explanation.nextAction = 'No scanner action is required; validate manually if org context suggests evidence should exist.';
        } else if (
            status.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_SKIPPED
        ) {
            explanation.result = 'Not run';
            explanation.why = 'This family was not included in the retained scan plan.';
            explanation.nextAction = 'Run a complete scan if this family must be assessed.';
        } else if (
            status.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED
        ) {
            explanation.result = 'Not assessed';
            explanation.why = 'The source was unsupported in the org or API context retained for this scan.';
            explanation.nextAction = 'Review the documented source prerequisites and verify the feature manually in Salesforce Setup.';
        } else if (
            status.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR
        ) {
            explanation.result = 'Scanner issue';
            explanation.why = 'The scanner did not complete this family successfully.';
            explanation.nextAction = 'Review source prerequisites and run a new complete scan.';
        } else if (
            status.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE
        ) {
            explanation.result = 'Not assessed';
            explanation.why = status.safeReasonCode == REASON_CAPACITY_TRUNCATED
                ? 'The source population exceeded this scan’s safe read capacity, so complete evidence was not retained.'
                : 'A required read-only source was unavailable for this family.';
            explanation.nextAction = status.safeReasonCode == REASON_CAPACITY_TRUNCATED
                ? 'Review the scan capacity and retained evidence before relying on this family.'
                : 'Verify least-privilege source access and run a new complete scan.';
        } else if (
            status.evidenceState ==
            SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED
        ) {
            explanation.result = 'Not assessed';
            explanation.why = 'The scan retained no usable output for this expected family.';
            explanation.nextAction = 'Run a new complete scan and review the family if evidence is still not returned.';
        } else {
            explanation.result = 'Not assessed';
            explanation.why = 'No structured retained state could be reconstructed safely for this family.';
            explanation.nextAction = 'Run a current complete scan before relying on this evidence area.';
        }
        return explanation;
    }

    private static Boolean hasZeroSiteAndExperienceEvidence(
        RetainedSiteEvidence siteEvidence
    ) {
        return siteEvidence != null &&
            siteEvidence.siteTotalRowReturned == true &&
            siteEvidence.siteTotalValue == 0 &&
            siteEvidence.networkTotalRowReturned == true &&
            siteEvidence.networkTotalValue == 0;
    }

    private static String buildSiteEvidenceSummary(
        RetainedSiteEvidence siteEvidence
    ) {
        if (
            siteEvidence.siteTotalRowReturned == true &&
            siteEvidence.siteTotalValue == 0
        ) {
            return 'Salesforce Sites were assessed and zero Sites were observed.';
        }
        if (
            siteEvidence.siteTotalRowReturned == true &&
            siteEvidence.siteTotalValue != null &&
            siteEvidence.siteTotalValue > 0
        ) {
            return 'Salesforce Sites were assessed and evidence was returned.';
        }
        return 'Salesforce Sites were assessed and retained evidence.';
    }

    private static Map<Id, RetainedSiteEvidence> loadSiteEvidence(
        Set<Id> scanIds,
        Set<Id> sourceOrgIds
    ) {
        Map<Id, RetainedSiteEvidence> evidenceByScanId = new Map<Id, RetainedSiteEvidence>();
        if (
            scanIds == null ||
            scanIds.isEmpty() ||
            sourceOrgIds == null ||
            sourceOrgIds.isEmpty()
        ) {
            return evidenceByScanId;
        }

        for (Security_Metric__c metric : [
            SELECT SecurityScan__c, MetricKey__c, NumberValue__c
            FROM Security_Metric__c
            WHERE
                SecurityScan__c IN :scanIds
                AND Source_Org__c IN :sourceOrgIds
                AND MetricKey__c IN :SITE_EXPLANATION_METRIC_KEYS
            WITH USER_MODE
            ORDER BY SecurityScan__c, MetricKey__c, CreatedDate DESC
            LIMIT :QUERY_LIMIT
        ]) {
            if (!evidenceByScanId.containsKey(metric.SecurityScan__c)) {
                evidenceByScanId.put(
                    metric.SecurityScan__c,
                    new RetainedSiteEvidence()
                );
            }
            RetainedSiteEvidence siteEvidence = evidenceByScanId.get(
                metric.SecurityScan__c
            );
            if (SITE_METRIC_KEYS.contains(metric.MetricKey__c)) {
                siteEvidence.siteMetricReturned = true;
            }
            if (
                metric.MetricKey__c == SITE_TOTAL_METRIC_KEY &&
                siteEvidence.siteTotalRowReturned != true
            ) {
                siteEvidence.siteTotalRowReturned = true;
                siteEvidence.siteTotalValue = metric.NumberValue__c;
            } else if (
                metric.MetricKey__c == NETWORK_TOTAL_METRIC_KEY &&
                siteEvidence.networkTotalRowReturned != true
            ) {
                siteEvidence.networkTotalRowReturned = true;
                siteEvidence.networkTotalValue = metric.NumberValue__c;
            }
        }
        return evidenceByScanId;
    }

    private static Map<Id, Set<String>> loadPrincipalUnauthenticatedFamilies(
        Set<Id> scanIds
    ) {
        Map<Id, Set<String>> familiesByScanId = new Map<Id, Set<String>>();
        for (Security_Scan_Detail__c detail : [
            SELECT SecurityScan__c, ScannerFamilyKey__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c IN :scanIds
                AND ScannerFamilyKey__c != NULL
                AND Status__c = :PRINCIPAL_UNAUTHENTICATED_STATUS
            WITH USER_MODE
            LIMIT 50000
        ]) {
            if (!familiesByScanId.containsKey(detail.SecurityScan__c)) {
                familiesByScanId.put(detail.SecurityScan__c, new Set<String>());
            }
            familiesByScanId.get(detail.SecurityScan__c)
                .add(detail.ScannerFamilyKey__c);
        }
        return familiesByScanId;
    }

    private static String displayEvidenceLevel(String rawLevel) {
        if ('TopIssues'.equalsIgnoreCase(rawLevel)) {
            return 'Top issues';
        }
        if ('Balanced'.equalsIgnoreCase(rawLevel)) {
            return 'Core posture';
        }
        if ('Everything'.equalsIgnoreCase(rawLevel)) {
            return 'Everything';
        }
        return 'Not recorded';
    }

    private static String displayExecution(String rawStatus) {
        if ('Completed'.equalsIgnoreCase(rawStatus)) {
            return 'Completed';
        }
        if ('Completed With Warnings'.equalsIgnoreCase(rawStatus)) {
            return 'Completed with warnings';
        }
        if ('Failed'.equalsIgnoreCase(rawStatus)) {
            return 'Failed';
        }
        if ('Error'.equalsIgnoreCase(rawStatus)) {
            return 'Error';
        }
        if ('Running'.equalsIgnoreCase(rawStatus)) {
            return 'Running';
        }
        if ('Queued'.equalsIgnoreCase(rawStatus)) {
            return 'Queued';
        }
        return 'Not recorded';
    }
}
