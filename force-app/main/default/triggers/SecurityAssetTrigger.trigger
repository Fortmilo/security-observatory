trigger SecurityAssetTrigger on Security_Asset__c(
    before insert,
    before update
) {
    SecuritySourceOrgService.populateLocalSourceOrg(Trigger.new);
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
