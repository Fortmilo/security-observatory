trigger SecurityAssetUsageTrigger on Security_Asset_Usage__c(
    before insert,
    before update
) {
    if (Trigger.isInsert) {
        SecuritySourceOrgService.populateScanOutputSourceOrg(
            Trigger.new,
            'SecurityScan__c'
        );
    }
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
