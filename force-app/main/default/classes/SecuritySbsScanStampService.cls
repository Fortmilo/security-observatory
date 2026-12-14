public inherited sharing class SecuritySbsScanStampService {
    public static final String OVERLAY_MODE_NATIVE_ONLY = 'Native Only';
    public static final String OVERLAY_MODE_SBS_OVERLAY = 'SBS Overlay';

    private static final String REGISTRY_RECORD_STATUS_CURRENT = 'Current';
    private static final Integer MAX_STAMP_TEXT_LENGTH = 80;
    private static final List<String> FORBIDDEN_STAMP_FRAGMENTS = new List<String>{
        '<xml',
        'raw xml',
        'guidance prose',
        'audit procedure',
        'access token',
        'refresh token',
        'session id',
        'session_id',
        'authorization',
        'bearer ',
        'password',
        'secret',
        'private key',
        'certificate body',
        'raw ip',
        'ip address'
    };

    @TestVisible
    private static Boolean forceResolverFailureForTest = false;

    public class ScanStamp {
        public Boolean enabledForRun;
        public String overlayMode;
        public String registryKey;
        public String registryVersion;
        public Datetime registryLoadedAt;
        public Integer mappingRevision;
        public Integer controlOutcomeRowReservation;
        public Id registryId;
    }

    public static ScanStamp applyStamp(Security_Scan__c scanRecord) {
        if (scanRecord == null) {
            return nativeOnlyStamp();
        }

        ScanStamp stamp = resolveStamp();
        scanRecord.SBS_Enabled_For_Run__c = stamp.enabledForRun;
        scanRecord.SBS_Overlay_Mode__c = stamp.overlayMode;
        scanRecord.SBS_Registry_Key__c = stamp.registryKey;
        scanRecord.SBS_Registry_Version__c = stamp.registryVersion;
        scanRecord.SBS_Registry_Loaded_At__c = stamp.registryLoadedAt;
        return stamp;
    }

    public static void persistRetainedMappingRevision(
        Id scanId,
        ScanStamp stamp
    ) {
        if (
            scanId == null ||
            stamp == null ||
            stamp.mappingRevision == null ||
            stamp.mappingRevision <= 0
        ) {
            return;
        }

        Security_Scan__c retainedIdentity = new Security_Scan__c(
            Id = scanId,
            SBS_Mapping_Revision__c = stamp.mappingRevision
        );
        Database.SaveResult saveResult = Database.update(
            retainedIdentity,
            AccessLevel.SYSTEM_MODE
        );
        if (!saveResult.isSuccess()) {
            throw new SecuritySbsScanStampException(
                'Selected-scan SBS mapping identity could not be retained.'
            );
        }
    }

    public static ScanStamp resolveStamp() {
        try {
            if (Test.isRunningTest() && forceResolverFailureForTest == true) {
                throw new ForcedResolverException(
                    'Forced SBS stamp resolver failure.'
                );
            }

            List<Security_SBS_Registry__c> candidates = [
                SELECT
                    Id,
                    Registry_Key__c,
                    Version_Label__c,
                    Loaded_At__c,
                    Mapping_Revision__c,
                    Control_Count__c
                FROM Security_SBS_Registry__c
                WHERE
                    Is_Current__c = TRUE
                    AND Status__c = :REGISTRY_RECORD_STATUS_CURRENT
                WITH USER_MODE
                LIMIT 2
            ];

            if (candidates.size() != 1) {
                return nativeOnlyStamp();
            }

            Security_SBS_Registry__c registryRecord = candidates[0];
            String registryKey = normaliseStampText(
                registryRecord.Registry_Key__c
            );
            String registryVersion = normaliseStampText(
                registryRecord.Version_Label__c
            );

            if (
                String.isBlank(registryKey) ||
                String.isBlank(registryVersion) ||
                registryRecord.Loaded_At__c == null
            ) {
                return nativeOnlyStamp();
            }

            ScanStamp stamp = nativeOnlyStamp();
            stamp.enabledForRun = true;
            stamp.overlayMode = OVERLAY_MODE_SBS_OVERLAY;
            stamp.registryKey = registryKey;
            stamp.registryVersion = registryVersion;
            stamp.registryLoadedAt = registryRecord.Loaded_At__c;
            stamp.registryId = registryRecord.Id;
            stamp.mappingRevision = normalisePositiveInteger(
                registryRecord.Mapping_Revision__c
            );
            stamp.controlOutcomeRowReservation = resolveReservationForRegistry(
                registryRecord
            );
            return stamp;
        } catch (Exception ex) {
            return nativeOnlyStamp();
        }
    }

    private static ScanStamp nativeOnlyStamp() {
        ScanStamp stamp = new ScanStamp();
        stamp.enabledForRun = false;
        stamp.overlayMode = OVERLAY_MODE_NATIVE_ONLY;
        stamp.registryKey = null;
        stamp.registryVersion = null;
        stamp.registryLoadedAt = null;
        stamp.mappingRevision = null;
        stamp.controlOutcomeRowReservation = 0;
        stamp.registryId = null;
        return stamp;
    }

    public static Integer recheckStampedControlOutcomeRowReservation(
        ScanStamp stamp
    ) {
        if (stamp == null) {
            return SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
        }
        if (stamp.enabledForRun != true) {
            return 0;
        }
        if (stamp.registryId == null) {
            return SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
        }

        try {
            List<Security_SBS_Registry__c> candidates = [
                SELECT Id, Control_Count__c
                FROM Security_SBS_Registry__c
                WHERE Id = :stamp.registryId
                WITH USER_MODE
                LIMIT 1
            ];
            return candidates.size() == 1
                ? resolveReservationForRegistry(candidates[0])
                : SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
        } catch (Exception ignoredException) {
            return SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
        }
    }

    public static Integer resolveCurrentControlOutcomeRowReservation() {
        try {
            List<Security_SBS_Registry__c> candidates = [
                SELECT Id, Control_Count__c
                FROM Security_SBS_Registry__c
                WHERE
                    Is_Current__c = TRUE
                    AND Status__c = :REGISTRY_RECORD_STATUS_CURRENT
                WITH USER_MODE
                LIMIT 2
            ];
            if (candidates.isEmpty()) {
                return 0;
            }
            if (candidates.size() != 1) {
                return SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
            }
            return resolveReservationForRegistry(candidates[0]);
        } catch (Exception ignoredException) {
            return SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
        }
    }

    private static Integer resolveReservationForRegistry(
        Security_SBS_Registry__c registryRecord
    ) {
        Integer declaredCount = normaliseBoundedControlCount(
            registryRecord == null ? null : registryRecord.Control_Count__c
        );
        if (
            registryRecord == null ||
            registryRecord.Id == null ||
            declaredCount == null
        ) {
            return SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
        }

        try {
            Integer activeControlQueryLimit =
                SecuritySbsXmlParserService.MAX_CONTROL_COUNT + 1;
            List<Security_SBS_Control__c> activeControls = [
                SELECT Id
                FROM Security_SBS_Control__c
                WHERE Registry__c = :registryRecord.Id AND Is_Active__c = TRUE
                WITH USER_MODE
                LIMIT :activeControlQueryLimit
            ];
            return activeControls.size() == declaredCount
                ? declaredCount
                : SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
        } catch (Exception ignoredException) {
            return SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
        }
    }

    @TestVisible
    private static Integer normaliseBoundedControlCount(Decimal rawValue) {
        if (
            rawValue == null ||
            rawValue != rawValue.setScale(0) ||
            rawValue < 0 ||
            rawValue > SecuritySbsXmlParserService.MAX_CONTROL_COUNT
        ) {
            return null;
        }
        return Integer.valueOf(String.valueOf(rawValue.setScale(0)));
    }

    private static Integer normalisePositiveInteger(Decimal rawValue) {
        if (
            rawValue == null ||
            rawValue != rawValue.setScale(0) ||
            rawValue <= 0
        ) {
            return null;
        }
        return Integer.valueOf(String.valueOf(rawValue.setScale(0)));
    }

    private static String normaliseStampText(String value) {
        if (String.isBlank(value)) {
            return null;
        }

        String text = value
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .trim();

        while (text.contains('  ')) {
            text = text.replace('  ', ' ');
        }

        if (containsForbiddenStampFragment(text)) {
            return null;
        }

        return text.length() > MAX_STAMP_TEXT_LENGTH
            ? text.substring(0, MAX_STAMP_TEXT_LENGTH)
            : text;
    }

    private static Boolean containsForbiddenStampFragment(String value) {
        String lowerValue = value == null ? '' : value.toLowerCase();

        for (String forbiddenFragment : FORBIDDEN_STAMP_FRAGMENTS) {
            if (lowerValue.contains(forbiddenFragment)) {
                return true;
            }
        }

        return false;
    }

    private class ForcedResolverException extends Exception {
    }

    public class SecuritySbsScanStampException extends Exception {
    }
}
