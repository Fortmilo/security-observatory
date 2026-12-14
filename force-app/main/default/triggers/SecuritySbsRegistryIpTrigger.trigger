trigger SecuritySbsRegistryIpTrigger on Security_SBS_Registry__c(
    before insert,
    before update
) {
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
