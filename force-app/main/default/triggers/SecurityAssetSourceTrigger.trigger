trigger SecurityAssetSourceTrigger on Security_Asset_Source__c(
    before insert,
    before update
) {
    SecuritySourceOrgService.populateAssetSourceOrg(Trigger.new);
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
