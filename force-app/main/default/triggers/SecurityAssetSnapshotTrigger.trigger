trigger SecurityAssetSnapshotTrigger on Security_Asset_Snapshot__c(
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
