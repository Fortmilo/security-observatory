trigger SecuritySbsUploadAuditIpTrigger on Security_SBS_Upload_Audit__c(
    before insert,
    before update
) {
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
