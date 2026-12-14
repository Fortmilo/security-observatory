trigger SecurityScanDetailTrigger on Security_Scan_Detail__c(
    before insert,
    before update
) {
    if (Trigger.isInsert) {
        SecurityEvidenceType.prepareDetails(Trigger.new);
        SecuritySourceOrgService.populateScanOutputSourceOrg(
            Trigger.new,
            'SecurityScan__c'
        );
        for (Security_Scan_Detail__c detailRecord : Trigger.new) {
            if (
                String.isBlank(detailRecord.ScannerFamilyKey__c) &&
                !SecurityScannerFamilyAttributionService.isBookkeepingDetailType(
                    detailRecord.DetailType__c
                )
            ) {
                detailRecord.ScannerFamilyKey__c = SecurityScannerFamilyAttributionService.resolveDetail(
                    detailRecord
                );
            }
        }
    }
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
