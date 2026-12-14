public inherited sharing class SecurityObservatoryComparisonReadService {
    private static final Integer COMPARISON_SCAN_OPTION_LIMIT = 50;
    private static final Set<String> COMPARISON_ELIGIBLE_SCAN_STATUSES = new Set<String>{
        'Completed',
        'Completed With Warnings'
    };

    public static SecurityScanComparisonService.ComparisonResult getLatestComparison() {
        return SecurityScanComparisonService.getLatestComparison();
    }

    public static SecurityScanComparisonService.ComparisonResult compareScans(
        Id baselineScanId,
        Id currentScanId
    ) {
        return SecurityScanComparisonService.compareScans(
            baselineScanId,
            currentScanId
        );
    }

    public static List<SecurityObservatoryController.ScanOption> getComparisonScanOptions() {
        String localOrgId = UserInfo.getOrganizationId();
        List<SecurityObservatoryController.ScanOption> options = new List<SecurityObservatoryController.ScanOption>();

        try {
            for (Security_Scan__c scanRecord : [
                SELECT
                    Id,
                    Name,
                    ScanStatus__c,
                    CreatedDate,
                    Source_Org__c,
                    ErrorCount__c,
                    EffectiveEvidenceLevel__c
                FROM Security_Scan__c
                WHERE
                    ScanStatus__c IN :COMPARISON_ELIGIBLE_SCAN_STATUSES
                    AND SourceOrgId__c = :localOrgId
                WITH USER_MODE
                ORDER BY CreatedDate DESC
                LIMIT :COMPARISON_SCAN_OPTION_LIMIT
            ]) {
                options.add(buildComparisonScanOption(scanRecord));
            }
        } catch (QueryException queryException) {
            throw new AuraHandledException(
                'Unable to load comparison scan options.'
            );
        }

        return options;
    }

    public static SecurityEntitlementComparisonService.EntitlementComparisonResult getLatestEntitlementComparison() {
        String localOrgId = UserInfo.getOrganizationId();
        List<Security_Scan__c> scans = [
            SELECT Id
            FROM Security_Scan__c
            WHERE
                ScanStatus__c IN ('Completed', 'Completed With Warnings')
                AND (SourceOrgId__c = :localOrgId
                OR SourceOrgId__c = NULL)
            WITH USER_MODE
            ORDER BY CreatedDate DESC
            LIMIT 1
        ];

        if (scans.isEmpty()) {
            return SecurityEntitlementComparisonService.previewPolicyCoverage(
                null
            );
        }

        return SecurityEntitlementComparisonService.previewPolicyCoverage(
            scans[0].Id
        );
    }

    public static SecurityEntitlementComparisonService.EntitlementComparisonResult getEntitlementComparison(
        Id scanId
    ) {
        return SecurityEntitlementComparisonService.previewPolicyCoverage(
            scanId
        );
    }

    private static SecurityObservatoryController.ScanOption buildComparisonScanOption(
        Security_Scan__c scanRecord
    ) {
        SecurityObservatoryController.ScanOption option = new SecurityObservatoryController.ScanOption();
        option.scanId = scanRecord.Id;
        option.name = scanRecord.Name;
        option.status = scanRecord.ScanStatus__c;
        option.createdDate = scanRecord.CreatedDate;
        option.sourceOrgId = scanRecord.Source_Org__c;
        option.label = buildComparisonScanOptionLabel(scanRecord);
        SecurityScanComparisonService.ScanEvidenceCompleteness evidence = SecurityScanComparisonService.buildScanEvidenceCompleteness(
            scanRecord
        );
        option.hasIncompleteEvidence = evidence.hasIncompleteEvidence;
        option.evidenceState = evidence.evidenceState;
        option.evidenceStateLabel = evidence.evidenceStateLabel;
        option.scannerErrorCount = evidence.scannerErrorCount;
        return option;
    }

    @TestVisible
    private static String buildComparisonScanOptionLabel(
        Security_Scan__c scanRecord
    ) {
        String scanName = String.isBlank(scanRecord.Name)
            ? 'Unnamed scan'
            : scanRecord.Name;
        String status = String.isBlank(scanRecord.ScanStatus__c)
            ? 'Unknown'
            : scanRecord.ScanStatus__c;
        String createdDateDisplay = scanRecord.CreatedDate == null
            ? 'Date not captured'
            : scanRecord.CreatedDate.format('yyyy-MM-dd HH:mm');
        String separator =
            ' ' +
            String.fromCharArray(new List<Integer>{ 8212 }) +
            ' ';
        return scanName + separator + createdDateDisplay + separator + status;
    }
}
