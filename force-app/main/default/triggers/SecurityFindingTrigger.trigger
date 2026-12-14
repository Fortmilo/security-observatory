trigger SecurityFindingTrigger on Security_Finding__c(
    before insert,
    before update
) {
    if (Trigger.isInsert) {
        SecurityEvidenceType.prepareFindings(Trigger.new);
        SecuritySourceOrgService.populateScanOutputSourceOrg(
            Trigger.new,
            'SecurityScan__c'
        );
        for (Security_Finding__c findingRecord : Trigger.new) {
            if (String.isBlank(findingRecord.ScannerFamilyKey__c)) {
                findingRecord.ScannerFamilyKey__c = SecurityScannerFamilyAttributionService.resolve(
                    findingRecord
                );
            }
            findingRecord.CanonicalDomain__c = SecurityScannerFamilyAttributionService.resolveCanonicalDomain(
                findingRecord,
                findingRecord.ScannerFamilyKey__c
            );
        }
    }
    if (
        Trigger.isUpdate &&
        !SecurityScannerFamilyAttributionService.isClassificationBackfillActive()
    ) {
        for (Security_Finding__c findingRecord : Trigger.new) {
            if (
                findingRecord.CanonicalDomain__c !=
                ((Security_Finding__c) Trigger.oldMap.get(findingRecord.Id))
                    .CanonicalDomain__c
            ) {
                findingRecord.CanonicalDomain__c = SecurityScannerFamilyAttributionService.resolveCanonicalDomain(
                    findingRecord,
                    findingRecord.ScannerFamilyKey__c
                );
            }
        }
    }
    if (
        !SecurityScannerFamilyAttributionService.isClassificationBackfillActive()
    ) {
        SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
    }
}
