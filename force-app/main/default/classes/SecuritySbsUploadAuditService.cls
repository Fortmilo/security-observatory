public inherited sharing class SecuritySbsUploadAuditService {
    public static final String STATUS_APPLIED = 'Applied';
    public static final String STATUS_VALIDATION_FAILED = 'Validation Failed';
    public static final String STATUS_LOAD_FAILED = 'Load Failed';
    public static final String STATUS_UNAUTHORISED = 'Unauthorised';
    public static final String STATUS_ALREADY_LOADED = 'Already Loaded';

    private static final Integer VERSION_LABEL_MAX_LENGTH = 255;
    private static final Integer REGISTRY_KEY_MAX_LENGTH = 255;
    private static final Integer REASON_CODE_MAX_LENGTH = 80;
    private static final Integer OUTCOME_MESSAGE_MAX_LENGTH = 500;

    private static final Set<String> ALLOWED_VALIDATION_STATUSES = new Set<String>{
        STATUS_APPLIED,
        STATUS_VALIDATION_FAILED,
        STATUS_LOAD_FAILED,
        STATUS_UNAUTHORISED,
        STATUS_ALREADY_LOADED
    };

    public class AuditRequest {
        public String validationStatus;
        public String resultingVersionLabel;
        public String registryKey;
        public Integer parsedControlCount;
        public String outcomeReasonCode;
        public String outcomeMessage;
    }

    public static void logAttempt(AuditRequest request) {
        try {
            AuditRequest safeRequest = request == null
                ? new AuditRequest()
                : request;
            Security_SBS_Upload_Audit__c auditRecord = new Security_SBS_Upload_Audit__c();
            auditRecord.Validation_Status__c = normaliseValidationStatus(
                safeRequest.validationStatus
            );
            auditRecord.Resulting_Version_Label__c = sanitiseText(
                safeRequest.resultingVersionLabel,
                VERSION_LABEL_MAX_LENGTH
            );
            auditRecord.Registry_Key__c = sanitiseText(
                safeRequest.registryKey,
                REGISTRY_KEY_MAX_LENGTH
            );
            auditRecord.Parsed_Control_Count__c = normaliseCount(
                safeRequest.parsedControlCount
            );
            auditRecord.Outcome_Reason_Code__c = normaliseReasonCode(
                safeRequest.outcomeReasonCode
            );
            auditRecord.Outcome_Message__c = sanitiseText(
                safeRequest.outcomeMessage,
                OUTCOME_MESSAGE_MAX_LENGTH
            );

            Database.SaveResult saveResult = Database.insert(
                auditRecord,
                AccessLevel.USER_MODE
            );
            if (!saveResult.isSuccess()) {
                return;
            }
        } catch (Exception ex) {
            return;
        }
    }

    private static String normaliseValidationStatus(String validationStatus) {
        String safeStatus = sanitiseText(validationStatus, 40);
        return ALLOWED_VALIDATION_STATUSES.contains(safeStatus)
            ? safeStatus
            : STATUS_VALIDATION_FAILED;
    }

    private static Integer normaliseCount(Integer countValue) {
        if (countValue == null) {
            return null;
        }
        return countValue < 0 ? 0 : countValue;
    }

    private static String normaliseReasonCode(String reasonCode) {
        String safeReasonCode = sanitiseText(
            reasonCode,
            REASON_CODE_MAX_LENGTH
        );
        if (String.isBlank(safeReasonCode)) {
            return null;
        }

        safeReasonCode = safeReasonCode.toLowerCase();
        safeReasonCode = safeReasonCode.replaceAll('[^a-z0-9_]+', '_');
        while (safeReasonCode.contains('__')) {
            safeReasonCode = safeReasonCode.replace('__', '_');
        }
        while (safeReasonCode.startsWith('_')) {
            safeReasonCode = safeReasonCode.substring(1);
        }
        while (safeReasonCode.endsWith('_')) {
            safeReasonCode = safeReasonCode.substring(
                0,
                safeReasonCode.length() - 1
            );
        }
        return String.isBlank(safeReasonCode)
            ? null
            : truncate(safeReasonCode, REASON_CODE_MAX_LENGTH);
    }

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
        safeValue = safeValue.replaceAll(
            '(?i)https?://[^\\s\\"]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)-----BEGIN [^-]+-----',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)-----END [^-]+-----',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)\\b(access[_-]?token|refresh[_-]?token|session[_-]?id|sessionid|client[_-]?secret|password|passwd|api[_-]?key|private key|credential|secret)\\b\\s*[:=]\\s*[^\\s\\"]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)(access[_-]?token|refresh[_-]?token|session[_-]?id|sessionid|client[_-]?secret|password|passwd|api[_-]?key|private key|credential|secret)\\s*[:=]\\s*[^\\s\\"]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)\\b(access[_-]?token|refresh[_-]?token|session[_-]?id|sessionid|client[_-]?secret|password|passwd|api[_-]?key|private key|credential|secret)\\b',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)(access[_-]?token|refresh[_-]?token|session[_-]?id|sessionid|client[_-]?secret|password|passwd|api[_-]?key|private key|credential|secret)',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)\\b(pass|clean|compliant|secure|certified|compliance|certification)\\b',
            '[redacted]'
        );
        while (safeValue.contains('  ')) {
            safeValue = safeValue.replace('  ', ' ');
        }
        safeValue = SecurityIpAddressSanitizer.redact(safeValue.trim());

        return String.isBlank(safeValue)
            ? null
            : truncate(safeValue, maxLength);
    }

    private static String truncate(String value, Integer maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength);
    }
}
