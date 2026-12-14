trigger SecurityScanTrigger on Security_Scan__c(before insert, before update) {
    if (Trigger.isInsert) {
        SecuritySourceOrgService.populateScanSourceOrg(Trigger.new);
    }
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
