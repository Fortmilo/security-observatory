public with sharing class SecuritySbsUploadController {
    @TestVisible
    private static final String UPLOAD_CUSTOM_PERMISSION = 'Security_Observatory_SBS_Metadata_Upload';
    @TestVisible
    private static Boolean canUploadOverride;
    @TestVisible
    private static Boolean forceUnexpectedLoadFailureForTest;
    public static final Integer MAX_FILE_SIZE_BYTES = SecuritySbsXmlParserService.MAX_INPUT_CHARACTERS;

    private static final String STATUS_KEY_APPLIED = 'applied';
    private static final String STATUS_KEY_MISSING_PERMISSION = 'missing_permission';
    private static final String STATUS_KEY_BLANK_XML = 'blank_xml';
    private static final String STATUS_KEY_SIZE_EXCEEDED = 'size_exceeded';
    private static final String STATUS_KEY_VALIDATION_FAILED = 'validation_failed';
    private static final String STATUS_KEY_LOAD_FAILED = 'load_failed';
    private static final String STATUS_KEY_ALREADY_LOADED = 'already_loaded';
    private static final String STATUS_KEY_UNSUPPORTED_VERSION = 'unsupported_version';

    private static final String MESSAGE_PERMISSION_REQUIRED = 'SBS metadata upload permission is required.';
    private static final String MESSAGE_BLANK_XML = 'SBS XML input is required.';
    private static final String MESSAGE_VALIDATION_FAILED = 'SBS XML validation failed.';
    private static final String MESSAGE_XML_FILE_REQUIRED = 'SBS upload expects an XML file.';
    private static final String MESSAGE_LOAD_FAILED = 'SBS registry load could not be completed.';
    private static final String MESSAGE_APPLIED = 'SBS XML upload applied.';

    private class UnexpectedUploadException extends Exception {
    }

    public class UploadStatus {
        @AuraEnabled
        public Boolean canUpload;
        @AuraEnabled
        public Integer maxFileSizeBytes;
        @AuraEnabled
        public String currentRegistryStatus;
        @AuraEnabled
        public String currentVersionLabel;
        @AuraEnabled
        public String currentRegistryKey;
        @AuraEnabled
        public String statusMessage;
    }

    public class UploadResult {
        @AuraEnabled
        public String statusKey;
        @AuraEnabled
        public String versionLabel;
        @AuraEnabled
        public String registryKey;
        @AuraEnabled
        public Integer parsedControlCount;
        @AuraEnabled
        public String outcomeMessage;
        @AuraEnabled
        public List<String> validationMessages;
    }

    @AuraEnabled(cacheable=true)
    public static UploadStatus getUploadStatus() {
        UploadStatus status = new UploadStatus();
        status.canUpload = canUpload();
        status.maxFileSizeBytes = MAX_FILE_SIZE_BYTES;

        SecuritySbsRegistryInventoryService.InventoryResult inventory = SecuritySbsRegistryInventoryService.selectCurrentControlInventory(
            1
        );
        status.currentRegistryStatus = sanitiseText(inventory.statusKey, 80);
        status.currentVersionLabel = sanitiseText(inventory.versionLabel, 255);
        status.currentRegistryKey = sanitiseText(inventory.registryKey, 255);
        status.statusMessage = statusMessageForInventory(inventory.statusKey);
        return (UploadStatus) SecurityIpAddressSanitizer.sanitiseDto(
            status,
            UploadStatus.class
        );
    }

    @AuraEnabled
    public static UploadResult uploadSbsXml(String xmlBody, String fileName) {
        if (!canUpload()) {
            logAudit(
                SecuritySbsUploadAuditService.STATUS_UNAUTHORISED,
                null,
                null,
                null,
                STATUS_KEY_MISSING_PERMISSION,
                MESSAGE_PERMISSION_REQUIRED
            );
            throw new AuraHandledException(MESSAGE_PERMISSION_REQUIRED);
        }

        if (String.isBlank(xmlBody)) {
            return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                validationFailure(STATUS_KEY_BLANK_XML, MESSAGE_BLANK_XML),
                UploadResult.class
            );
        }

        if (xmlBody.length() > MAX_FILE_SIZE_BYTES) {
            return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                validationFailure(
                    STATUS_KEY_SIZE_EXCEEDED,
                    sizeExceededMessage()
                ),
                UploadResult.class
            );
        }

        if (!isSupportedXmlFileName(fileName)) {
            return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                validationFailure(
                    STATUS_KEY_VALIDATION_FAILED,
                    MESSAGE_XML_FILE_REQUIRED
                ),
                UploadResult.class
            );
        }

        SecuritySbsXmlParserService.ParsedRegistry parsed;
        try {
            parsed = SecuritySbsXmlParserService.parse(xmlBody);
        } catch (SecuritySbsXmlParserService.ParserValidationException ex) {
            return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                validationFailure(
                    STATUS_KEY_VALIDATION_FAILED,
                    MESSAGE_VALIDATION_FAILED
                ),
                UploadResult.class
            );
        } catch (Exception ex) {
            return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                validationFailure(
                    STATUS_KEY_VALIDATION_FAILED,
                    MESSAGE_VALIDATION_FAILED
                ),
                UploadResult.class
            );
        }

        try {
            if (
                Test.isRunningTest() &&
                forceUnexpectedLoadFailureForTest == true
            ) {
                throw new UnexpectedUploadException('Forced upload failure');
            }

            SecuritySbsRegistryLoadService.LoadResult loadResult = SecuritySbsRegistryLoadService.load(
                parsed
            );
            logAudit(
                SecuritySbsUploadAuditService.STATUS_APPLIED,
                loadResult.versionLabel,
                loadResult.registryKey,
                loadResult.loadedControlCount,
                STATUS_KEY_APPLIED,
                MESSAGE_APPLIED
            );
            return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                buildResult(
                    STATUS_KEY_APPLIED,
                    loadResult.versionLabel,
                    loadResult.registryKey,
                    loadResult.loadedControlCount,
                    MESSAGE_APPLIED,
                    new List<String>()
                ),
                UploadResult.class
            );
        } catch (SecuritySbsRegistryLoadService.RegistryLoadException ex) {
            String reasonCode = SecuritySbsRegistryLoadService.reasonCodeFor(
                ex
            );
            String outcomeMessage = SecuritySbsRegistryLoadService.safeMessageFor(
                ex
            );
            if (
                reasonCode ==
                SecuritySbsRegistryLoadService.REASON_SUPPORTED_VERSION_ALREADY_LOADED
            ) {
                logAudit(
                    SecuritySbsUploadAuditService.STATUS_ALREADY_LOADED,
                    null,
                    null,
                    parsed.controlCount,
                    reasonCode,
                    outcomeMessage
                );
                return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                    buildResult(
                        STATUS_KEY_ALREADY_LOADED,
                        null,
                        null,
                        parsed.controlCount,
                        outcomeMessage,
                        new List<String>{ outcomeMessage }
                    ),
                    UploadResult.class
                );
            }
            if (
                reasonCode ==
                SecuritySbsRegistryLoadService.REASON_UNSUPPORTED_SBS_VERSION
            ) {
                logAudit(
                    SecuritySbsUploadAuditService.STATUS_VALIDATION_FAILED,
                    null,
                    null,
                    parsed.controlCount,
                    reasonCode,
                    outcomeMessage
                );
                return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                    buildResult(
                        STATUS_KEY_UNSUPPORTED_VERSION,
                        null,
                        null,
                        parsed.controlCount,
                        outcomeMessage,
                        new List<String>{ outcomeMessage }
                    ),
                    UploadResult.class
                );
            }
            logAudit(
                SecuritySbsUploadAuditService.STATUS_LOAD_FAILED,
                null,
                null,
                parsed.controlCount,
                reasonCode,
                outcomeMessage
            );
            return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                buildResult(
                    STATUS_KEY_LOAD_FAILED,
                    parsed.versionLabel,
                    null,
                    parsed.controlCount,
                    outcomeMessage,
                    new List<String>{ outcomeMessage }
                ),
                UploadResult.class
            );
        } catch (Exception ex) {
            logAudit(
                SecuritySbsUploadAuditService.STATUS_LOAD_FAILED,
                parsed.versionLabel,
                null,
                parsed.controlCount,
                STATUS_KEY_LOAD_FAILED,
                MESSAGE_LOAD_FAILED
            );
            return (UploadResult) SecurityIpAddressSanitizer.sanitiseDto(
                buildResult(
                    STATUS_KEY_LOAD_FAILED,
                    parsed.versionLabel,
                    null,
                    parsed.controlCount,
                    MESSAGE_LOAD_FAILED,
                    new List<String>{ MESSAGE_LOAD_FAILED }
                ),
                UploadResult.class
            );
        }
    }

    private static Boolean canUpload() {
        if (Test.isRunningTest() && canUploadOverride != null) {
            return canUploadOverride;
        }

        return FeatureManagement.checkPermission(UPLOAD_CUSTOM_PERMISSION);
    }

    private static UploadResult validationFailure(
        String reasonCode,
        String message
    ) {
        logAudit(
            SecuritySbsUploadAuditService.STATUS_VALIDATION_FAILED,
            null,
            null,
            null,
            reasonCode,
            message
        );
        return buildResult(
            reasonCode,
            null,
            null,
            null,
            message,
            new List<String>{ message }
        );
    }

    private static String sizeExceededMessage() {
        return 'SBS XML input exceeds the maximum supported size of ' +
            SecuritySbsXmlParserService.MAX_INPUT_SIZE_LABEL +
            '.';
    }

    private static void logAudit(
        String validationStatus,
        String versionLabel,
        String registryKey,
        Integer parsedControlCount,
        String reasonCode,
        String message
    ) {
        SecuritySbsUploadAuditService.AuditRequest request = new SecuritySbsUploadAuditService.AuditRequest();
        request.validationStatus = validationStatus;
        request.resultingVersionLabel = versionLabel;
        request.registryKey = registryKey;
        request.parsedControlCount = parsedControlCount;
        request.outcomeReasonCode = reasonCode;
        request.outcomeMessage = message;
        SecuritySbsUploadAuditService.logAttempt(request);
    }

    private static UploadResult buildResult(
        String statusKey,
        String versionLabel,
        String registryKey,
        Integer parsedControlCount,
        String outcomeMessage,
        List<String> validationMessages
    ) {
        UploadResult result = new UploadResult();
        result.statusKey = sanitiseText(statusKey, 80);
        result.versionLabel = sanitiseText(versionLabel, 255);
        result.registryKey = sanitiseText(registryKey, 255);
        result.parsedControlCount = parsedControlCount;
        result.outcomeMessage = sanitiseText(outcomeMessage, 500);
        result.validationMessages = new List<String>();
        if (validationMessages != null) {
            for (String validationMessage : validationMessages) {
                String safeMessage = sanitiseText(validationMessage, 255);
                if (!String.isBlank(safeMessage)) {
                    result.validationMessages.add(safeMessage);
                }
            }
        }
        return result;
    }

    private static String statusMessageForInventory(String statusKey) {
        if (
            statusKey ==
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_AVAILABLE ||
            statusKey ==
            SecuritySbsRegistryInventoryService.STATUS_KEY_CONTROLS_EMPTY
        ) {
            return 'Current SBS registry is available.';
        }
        if (
            statusKey ==
            SecuritySbsRegistryInventoryService.STATUS_KEY_REGISTRY_CONFLICT
        ) {
            return 'More than one current SBS registry needs review.';
        }
        if (
            statusKey ==
            SecuritySbsRegistryInventoryService.STATUS_KEY_NO_CURRENT_REGISTRY
        ) {
            return 'No current SBS registry is available.';
        }
        return 'Current SBS registry status is unavailable.';
    }

    private static Boolean isSupportedXmlFileName(String fileName) {
        if (String.isBlank(fileName)) {
            return true;
        }

        String safeFileName = fileName.trim().toLowerCase();
        return safeFileName.endsWith('.xml');
    }

    @TestVisible
    private static String sanitiseText(String value, Integer maxLength) {
        if (String.isBlank(value)) {
            return null;
        }

        String safeValue = value.trim();
        safeValue = safeValue.replace('\r', ' ');
        safeValue = safeValue.replace('\n', ' ');
        safeValue = safeValue.replace('\t', ' ');
        safeValue = safeValue.replace('<', ' ');
        safeValue = safeValue.replace('>', ' ');
        while (safeValue.contains('  ')) {
            safeValue = safeValue.replace('  ', ' ');
        }
        safeValue = SecurityIpAddressSanitizer.redact(safeValue.trim());
        if (String.isBlank(safeValue)) {
            return null;
        }
        return safeValue.length() > maxLength
            ? safeValue.substring(0, maxLength)
            : safeValue;
    }
}
