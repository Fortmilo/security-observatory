trigger SecuritySourceOrgIpTrigger on Security_Source_Org__c(
    before insert,
    before update
) {
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
