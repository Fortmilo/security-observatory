trigger SecurityRequiredRoleIpTrigger on Security_Asset_Required_Role__c(
    before insert,
    before update
) {
    SecurityIpAddressSanitizer.sanitiseRecords(Trigger.new);
}
