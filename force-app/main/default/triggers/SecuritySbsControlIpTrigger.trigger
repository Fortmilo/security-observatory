trigger SecuritySbsControlIpTrigger on Security_SBS_Control__c(
    before insert,
    before update
) {
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
