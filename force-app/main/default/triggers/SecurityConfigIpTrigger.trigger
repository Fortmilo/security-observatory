trigger SecurityConfigIpTrigger on Security_Observatory_Config__c(
    before insert,
    before update
) {
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
