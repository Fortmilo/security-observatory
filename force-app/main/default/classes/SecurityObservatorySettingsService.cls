public inherited sharing class SecurityObservatorySettingsService {
    private static final String DEFAULT_RECORD_NAME = 'Default';
    @TestVisible
    private static final Integer DEFAULT_DEVELOPER_RETENTION_COMPLETED_SCANS = 1;
    @TestVisible
    private static final Integer DEFAULT_SANDBOX_RETENTION_COMPLETED_SCANS = 3;
    @TestVisible
    private static final Integer DEFAULT_PRODUCTION_RETENTION_COMPLETED_SCANS = 3;
    @TestVisible
    private static final Integer DEFAULT_UNKNOWN_RETENTION_COMPLETED_SCANS = 1;
    @TestVisible
    private static final Integer DEFAULT_MAX_RETENTION_COMPLETED_SCANS = 10;
    @TestVisible
    private static final Integer MIN_RETENTION_COMPLETED_SCANS = 1;
    @TestVisible
    private static final Integer MAX_RETENTION_COMPLETED_SCANS = 10;
    private static final String RETENTION_RANGE_MESSAGE = 'Retained completed scans must be from 1 to 10.';
    @TestVisible
    private static final Boolean DEFAULT_PRESERVE_MONTHLY_BASELINE = true;
    @TestVisible
    private static final String DEFAULT_SCAN_CADENCE = 'Monthly';
    @TestVisible
    private static final String DEFAULT_EXPOSURE_LEVEL = 'TopIssues';
    @TestVisible
    private static final Boolean DEFAULT_ALLOW_EVERYTHING_IN_PRODUCTION = false;
    @TestVisible
    private static final Boolean DEFAULT_IS_ACTIVE = true;
    @TestVisible
    private static final Integer MAX_WARNINGS = 10;
    private static final Set<String> ALLOWED_SAVE_FIELDS = new Set<String>{
        'recordName',
        'active',
        'defaultEvidenceLevel',
        'intendedScanCadence',
        'retentionCompletedScans',
        'maxRetentionCompletedScans',
        'preserveMonthlyBaseline',
        'allowEverythingInProduction',
        'confirmProductionEverything'
    };

    private static final Set<String> ALLOWED_SCAN_CADENCES = new Set<String>{
        'Manual',
        'Monthly',
        'Weekly'
    };

    private static final Set<String> ALLOWED_EXPOSURE_LEVELS = new Set<String>{
        'TopIssues',
        'Balanced',
        'Everything'
    };

    @TestVisible
    private static Integer nextSettingsProviderCacheKey = 0;
    @TestVisible
    private static Integer cachedSettingsProviderCacheKey;
    @TestVisible
    private static EffectiveSettings cachedEffectiveSettings;
    @TestVisible
    private static SettingsProvider provider = new SettingsProvider();

    public class EffectiveSettings {
        @AuraEnabled
        public Integer retentionCompletedScans;
        @AuraEnabled
        public Integer maxRetentionCompletedScans;
        @AuraEnabled
        public Boolean preserveMonthlyBaseline;
        @AuraEnabled
        public String scanCadence;
        @AuraEnabled
        public String exposureLevel;
        @AuraEnabled
        public Boolean allowEverythingInProduction;
        @AuraEnabled
        public Boolean isActive;
        @AuraEnabled
        public Boolean isProduction;
        @AuraEnabled
        public String orgClassification;
        @AuraEnabled
        public Boolean configuredRecordFound;
        @AuraEnabled
        public Boolean runtimeOverrideFound;
        @AuraEnabled
        public String configurationSource;
        @AuraEnabled
        public Boolean usingFallback;
        @AuraEnabled
        public List<String> warnings;
    }

    public class AdminConfigurationView {
        @AuraEnabled
        public Boolean defaultRecordFound;
        @AuraEnabled
        public Boolean baselineRecordFound;
        @AuraEnabled
        public Boolean runtimeOverrideFound;
        @AuraEnabled
        public Boolean configuredRecordFound;
        @AuraEnabled
        public Boolean canManageSettings;
        @AuraEnabled
        public String configurationSource;
        @AuraEnabled
        public Boolean usingFallback;
        @AuraEnabled
        public Boolean isProduction;
        @AuraEnabled
        public String orgClassification;
        @AuraEnabled
        public String setupEditPath;
        @AuraEnabled
        public List<String> warnings;
        @AuraEnabled
        public Boolean configuredIsActive;
        @AuraEnabled
        public String configuredExposureLevel;
        @AuraEnabled
        public String configuredScanCadence;
        @AuraEnabled
        public Integer configuredRetentionCompletedScans;
        @AuraEnabled
        public Integer configuredMaxRetentionCompletedScans;
        @AuraEnabled
        public Boolean configuredPreserveMonthlyBaseline;
        @AuraEnabled
        public Boolean configuredAllowEverythingInProduction;
        @AuraEnabled
        public Boolean effectiveIsActive;
        @AuraEnabled
        public String effectiveExposureLevel;
        @AuraEnabled
        public String effectiveScanCadence;
        @AuraEnabled
        public Integer effectiveRetentionCompletedScans;
        @AuraEnabled
        public Integer effectiveMaxRetentionCompletedScans;
        @AuraEnabled
        public Boolean effectivePreserveMonthlyBaseline;
        @AuraEnabled
        public Boolean effectiveAllowEverythingInProduction;
        @AuraEnabled
        public Boolean warnExposureEverything;
        @AuraEnabled
        public Boolean warnAllowEverythingInProduction;
        @AuraEnabled
        public Boolean warnRetentionAboveMax;
    }

    private class SettingsLoadResult {
        Security_Observatory_Setting__mdt configuredRecord;
        Security_Observatory_Setting__mdt effectiveRecord;
        Boolean baselineRecordFound = false;
        Boolean runtimeOverrideFound = false;
        Boolean runtimeReadFailed = false;
        Boolean metadataReadFailed = false;
        Boolean inactiveRuntimeOverride = false;
        String configurationSource = 'Built-in safe defaults';
    }

    @TestVisible
    private virtual with sharing class SettingsProvider {
        private Integer cacheKey;

        protected SettingsProvider() {
            nextSettingsProviderCacheKey++;
            cacheKey = nextSettingsProviderCacheKey;
        }

        protected virtual Integer getCacheKey() {
            return cacheKey;
        }

        protected virtual Security_Observatory_Config__c getDefaultRuntimeOverride() {
            List<Security_Observatory_Config__c> runtimeOverrides = [
                SELECT
                    Id,
                    Name,
                    Active__c,
                    DefaultEvidenceLevel__c,
                    IntendedScanCadence__c,
                    RetentionCompletedScans__c,
                    MaxRetentionCompletedScans__c,
                    PreserveMonthlyBaseline__c,
                    AllowEverythingInProduction__c
                FROM Security_Observatory_Config__c
                WHERE Name = :DEFAULT_RECORD_NAME
                WITH USER_MODE
                ORDER BY LastModifiedDate DESC
                LIMIT 2
            ];

            if (runtimeOverrides.size() > 1) {
                throw new SettingsConfigurationException(
                    'Multiple Default runtime override records were found.'
                );
            }

            return runtimeOverrides.isEmpty() ? null : runtimeOverrides[0];
        }

        protected virtual Security_Observatory_Setting__mdt getDefaultActiveSetting() {
            if (!canReadSettingsMetadata()) {
                return null;
            }

            List<Security_Observatory_Setting__mdt> settings = [
                SELECT
                    RetentionCompletedScans__c,
                    MaxRetentionCompletedScans__c,
                    PreserveMonthlyBaseline__c,
                    ScanCadence__c,
                    ExposureLevel__c,
                    AllowEverythingInProduction__c,
                    IsActive__c
                FROM Security_Observatory_Setting__mdt
                WHERE DeveloperName = 'Default' AND IsActive__c = TRUE
                WITH USER_MODE
                LIMIT 1
            ];

            return settings.isEmpty() ? null : settings[0];
        }

        protected virtual Security_Observatory_Setting__mdt getDefaultSetting() {
            Security_Observatory_Setting__mdt activeSetting = getDefaultActiveSetting();

            if (activeSetting != null) {
                return activeSetting;
            }

            if (!canReadSettingsMetadata()) {
                return null;
            }

            List<Security_Observatory_Setting__mdt> settings = [
                SELECT
                    RetentionCompletedScans__c,
                    MaxRetentionCompletedScans__c,
                    PreserveMonthlyBaseline__c,
                    ScanCadence__c,
                    ExposureLevel__c,
                    AllowEverythingInProduction__c,
                    IsActive__c
                FROM Security_Observatory_Setting__mdt
                WHERE DeveloperName = 'Default'
                WITH USER_MODE
                LIMIT 1
            ];

            return settings.isEmpty() ? null : settings[0];
        }

        protected virtual Security_Observatory_Setting__mdt getDefaultSettingForAdminView() {
            Security_Observatory_Setting__mdt settingRecord = getDefaultSetting();

            if (settingRecord != null) {
                return settingRecord;
            }

            List<Security_Observatory_Setting__mdt> settings = [
                SELECT
                    RetentionCompletedScans__c,
                    MaxRetentionCompletedScans__c,
                    PreserveMonthlyBaseline__c,
                    ScanCadence__c,
                    ExposureLevel__c,
                    AllowEverythingInProduction__c,
                    IsActive__c
                FROM Security_Observatory_Setting__mdt
                WHERE DeveloperName = 'Default'
                WITH USER_MODE
                LIMIT 1
            ];

            return settings.isEmpty() ? null : settings[0];
        }

        protected virtual SecurityOrgClassificationService.OrgClassification getOrgClassification() {
            return SecurityOrgClassificationService.getCurrentClassification();
        }

        // Retained only for deterministic compatibility with existing test providers.
        protected virtual Boolean isProduction() {
            return null;
        }
    }

    public static EffectiveSettings getEffectiveSettings() {
        SettingsProvider effectiveProvider = provider == null
            ? new SettingsProvider()
            : provider;
        Integer providerCacheKey = effectiveProvider.getCacheKey();

        if (
            cachedEffectiveSettings != null &&
            cachedSettingsProviderCacheKey == providerCacheKey
        ) {
            return cloneEffectiveSettings(cachedEffectiveSettings);
        }

        SettingsLoadResult loadResult = loadSettings(effectiveProvider);
        SecurityOrgClassificationService.OrgClassification orgClassification = resolveOrgClassification(
            effectiveProvider
        );
        EffectiveSettings result = resolveEffectiveSettings(
            loadResult.effectiveRecord,
            orgClassification,
            loadResult.metadataReadFailed,
            loadResult.configurationSource == 'Custom Metadata baseline'
        );
        applyLoadResult(result, loadResult);
        cachedSettingsProviderCacheKey = providerCacheKey;
        cachedEffectiveSettings = cloneEffectiveSettings(result);
        return cloneEffectiveSettings(cachedEffectiveSettings);
    }

    public static AdminConfigurationView getAdminConfigurationView() {
        SettingsProvider effectiveProvider = provider == null
            ? new SettingsProvider()
            : provider;
        SecurityOrgClassificationService.OrgClassification orgClassification = resolveOrgClassification(
            effectiveProvider
        );
        SettingsLoadResult loadResult = loadSettings(effectiveProvider);
        Security_Observatory_Setting__mdt configuredRecord = loadResult.configuredRecord;
        EffectiveSettings effectiveSettings = resolveEffectiveSettings(
            loadResult.effectiveRecord,
            orgClassification,
            loadResult.metadataReadFailed,
            loadResult.configurationSource == 'Custom Metadata baseline'
        );
        applyLoadResult(effectiveSettings, loadResult);
        AdminConfigurationView view = new AdminConfigurationView();
        view.defaultRecordFound = configuredRecord != null;
        view.baselineRecordFound = loadResult.baselineRecordFound;
        view.runtimeOverrideFound = effectiveSettings.runtimeOverrideFound;
        view.configuredRecordFound = effectiveSettings.configuredRecordFound;
        view.canManageSettings = false;
        view.configurationSource = effectiveSettings.configurationSource;
        view.usingFallback = effectiveSettings.usingFallback;
        view.isProduction = effectiveSettings.isProduction;
        view.orgClassification = effectiveSettings.orgClassification;
        view.setupEditPath = 'Settings -> Evidence detail level -> Save settings';
        view.warnings = new List<String>(effectiveSettings.warnings);
        view.configuredIsActive = configuredRecord == null
            ? null
            : configuredRecord.IsActive__c;
        view.configuredExposureLevel = configuredRecord == null
            ? null
            : configuredRecord.ExposureLevel__c;
        view.configuredScanCadence = configuredRecord == null
            ? null
            : configuredRecord.ScanCadence__c;
        view.configuredRetentionCompletedScans = configuredRecord == null
            ? null
            : toInteger(configuredRecord.RetentionCompletedScans__c);
        view.configuredMaxRetentionCompletedScans = configuredRecord == null
            ? null
            : toInteger(configuredRecord.MaxRetentionCompletedScans__c);
        view.configuredPreserveMonthlyBaseline = configuredRecord == null
            ? null
            : configuredRecord.PreserveMonthlyBaseline__c;
        view.configuredAllowEverythingInProduction = configuredRecord == null
            ? null
            : configuredRecord.AllowEverythingInProduction__c;
        view.effectiveIsActive = effectiveSettings.isActive;
        view.effectiveExposureLevel = effectiveSettings.exposureLevel;
        view.effectiveScanCadence = effectiveSettings.scanCadence;
        view.effectiveRetentionCompletedScans = effectiveSettings.retentionCompletedScans;
        view.effectiveMaxRetentionCompletedScans = effectiveSettings.maxRetentionCompletedScans;
        view.effectivePreserveMonthlyBaseline = effectiveSettings.preserveMonthlyBaseline;
        view.effectiveAllowEverythingInProduction = effectiveSettings.allowEverythingInProduction;
        view.warnExposureEverything = equalsCanonicalValue(
            configuredRecord == null ? null : configuredRecord.ExposureLevel__c,
            'Everything'
        );
        view.warnAllowEverythingInProduction =
            configuredRecord != null &&
            configuredRecord.AllowEverythingInProduction__c == true;
        view.warnRetentionAboveMax =
            configuredRecord != null &&
            toInteger(configuredRecord.RetentionCompletedScans__c) != null &&
            toInteger(configuredRecord.RetentionCompletedScans__c) >
            DEFAULT_MAX_RETENTION_COMPLETED_SCANS;
        return view;
    }

    public static AdminConfigurationView saveDefaultRuntimeOverride(
        String requestJson
    ) {
        Map<String, Object> request = parseSaveRequest(requestJson);
        String recordName = requireString(request, 'recordName', 'Record name');

        if (recordName != DEFAULT_RECORD_NAME) {
            throw new AuraHandledException(
                'Only the Default Security Observatory configuration can be updated.'
            );
        }

        Boolean active = requireBoolean(request, 'active', 'Active');

        if (active == false) {
            saveRuntimeOverride(
                new Security_Observatory_Config__c(Active__c = false),
                false
            );
            resetEffectiveSettingsCache();
            return getAdminConfigurationView();
        }

        String evidenceLevel = requireAllowedValue(
            request,
            'defaultEvidenceLevel',
            'Default evidence level',
            ALLOWED_EXPOSURE_LEVELS
        );
        String scanCadence = requireAllowedValue(
            request,
            'intendedScanCadence',
            'Intended scan cadence',
            ALLOWED_SCAN_CADENCES
        );
        Integer retentionCompletedScans = requireInteger(
            request,
            'retentionCompletedScans',
            'Retention completed scans'
        );
        Integer maxRetentionCompletedScans = requireInteger(
            request,
            'maxRetentionCompletedScans',
            'Maximum retention completed scans'
        );
        Boolean preserveMonthlyBaseline = requireBoolean(
            request,
            'preserveMonthlyBaseline',
            'Preserve monthly baseline'
        );
        Boolean allowEverythingInProduction = requireBoolean(
            request,
            'allowEverythingInProduction',
            'Allow Everything in production'
        );

        validateRetention(retentionCompletedScans, maxRetentionCompletedScans);

        SettingsProvider effectiveProvider = provider == null
            ? new SettingsProvider()
            : provider;
        SecurityOrgClassificationService.OrgClassification orgClassification = resolveOrgClassification(
            effectiveProvider
        );
        if (evidenceLevel == 'Everything') {
            if (
                orgClassification ==
                SecurityOrgClassificationService.OrgClassification.Unknown
            ) {
                throw new AuraHandledException(
                    'Everything mode is unavailable because the org classification could not be confirmed.'
                );
            }

            if (
                orgClassification ==
                SecurityOrgClassificationService.OrgClassification.Production &&
                (!allowEverythingInProduction ||
                !optionalBoolean(request, 'confirmProductionEverything'))
            ) {
                throw new AuraHandledException(
                    'Everything mode in production requires the production override and explicit confirmation.'
                );
            }
        }

        Security_Observatory_Config__c runtimeOverride = new Security_Observatory_Config__c();
        runtimeOverride.Active__c = true;
        runtimeOverride.DefaultEvidenceLevel__c = evidenceLevel;
        runtimeOverride.IntendedScanCadence__c = scanCadence;
        runtimeOverride.RetentionCompletedScans__c = retentionCompletedScans;
        runtimeOverride.MaxRetentionCompletedScans__c = DEFAULT_MAX_RETENTION_COMPLETED_SCANS;
        runtimeOverride.PreserveMonthlyBaseline__c = preserveMonthlyBaseline;
        runtimeOverride.AllowEverythingInProduction__c = allowEverythingInProduction;
        saveRuntimeOverride(runtimeOverride, true);
        resetEffectiveSettingsCache();
        return getAdminConfigurationView();
    }

    private static SettingsLoadResult loadSettings(
        SettingsProvider effectiveProvider
    ) {
        SettingsLoadResult result = new SettingsLoadResult();
        Security_Observatory_Config__c runtimeOverride;

        try {
            runtimeOverride = effectiveProvider.getDefaultRuntimeOverride();
        } catch (Exception ex) {
            runtimeOverride = null;
            result.runtimeReadFailed = true;
        }

        Security_Observatory_Setting__mdt baselineRecord;
        try {
            baselineRecord = effectiveProvider.getDefaultSettingForAdminView();
            result.baselineRecordFound = baselineRecord != null;
        } catch (Exception ex) {
            baselineRecord = null;
            result.metadataReadFailed = true;
        }

        if (runtimeOverride != null) {
            result.runtimeOverrideFound = true;
            result.configuredRecord = mapRuntimeOverride(runtimeOverride);

            if (runtimeOverride.Active__c == true) {
                result.effectiveRecord = result.configuredRecord;
                result.configurationSource = 'Runtime override';
                result.metadataReadFailed = false;
                return result;
            }

            result.inactiveRuntimeOverride = true;
        }

        result.effectiveRecord = baselineRecord;
        if (result.configuredRecord == null) {
            result.configuredRecord = baselineRecord;
        }
        result.configurationSource = baselineRecord == null
            ? 'Built-in safe defaults'
            : 'Custom Metadata baseline';
        return result;
    }

    private static Security_Observatory_Setting__mdt mapRuntimeOverride(
        Security_Observatory_Config__c runtimeOverride
    ) {
        Security_Observatory_Setting__mdt mappedSetting = new Security_Observatory_Setting__mdt();
        mappedSetting.IsActive__c = runtimeOverride.Active__c;
        mappedSetting.ExposureLevel__c = runtimeOverride.DefaultEvidenceLevel__c;
        mappedSetting.ScanCadence__c = runtimeOverride.IntendedScanCadence__c;
        mappedSetting.RetentionCompletedScans__c = runtimeOverride.RetentionCompletedScans__c;
        mappedSetting.MaxRetentionCompletedScans__c = runtimeOverride.MaxRetentionCompletedScans__c;
        mappedSetting.PreserveMonthlyBaseline__c = runtimeOverride.PreserveMonthlyBaseline__c;
        mappedSetting.AllowEverythingInProduction__c = runtimeOverride.AllowEverythingInProduction__c;
        return mappedSetting;
    }

    private static void applyLoadResult(
        EffectiveSettings result,
        SettingsLoadResult loadResult
    ) {
        result.runtimeOverrideFound =
            loadResult.runtimeOverrideFound &&
            (!loadResult.inactiveRuntimeOverride ||
            !matchesEffectiveSettings(loadResult.configuredRecord, result));
        result.configurationSource = loadResult.configurationSource;

        if (loadResult.runtimeReadFailed) {
            result.usingFallback = true;
            addWarning(
                result,
                'Your saved settings could not be read, so the installed defaults are in use. Try again shortly.'
            );
        }
    }

    private static Boolean matchesEffectiveSettings(
        Security_Observatory_Setting__mdt configuredRecord,
        EffectiveSettings effectiveSettings
    ) {
        if (configuredRecord == null || effectiveSettings == null) {
            return false;
        }

        return (equalsCanonicalValue(
            configuredRecord.ExposureLevel__c,
            effectiveSettings.exposureLevel
        ) &&
        equalsCanonicalValue(
            configuredRecord.ScanCadence__c,
            effectiveSettings.scanCadence
        ) &&
        toInteger(configuredRecord.RetentionCompletedScans__c) ==
        effectiveSettings.retentionCompletedScans &&
        toInteger(configuredRecord.MaxRetentionCompletedScans__c) ==
        effectiveSettings.maxRetentionCompletedScans &&
        configuredRecord.PreserveMonthlyBaseline__c ==
        effectiveSettings.preserveMonthlyBaseline &&
        configuredRecord.AllowEverythingInProduction__c ==
        effectiveSettings.allowEverythingInProduction);
    }

    private static EffectiveSettings cloneEffectiveSettings(
        EffectiveSettings source
    ) {
        if (source == null) {
            return null;
        }

        EffectiveSettings clone = new EffectiveSettings();
        clone.retentionCompletedScans = source.retentionCompletedScans;
        clone.maxRetentionCompletedScans = source.maxRetentionCompletedScans;
        clone.preserveMonthlyBaseline = source.preserveMonthlyBaseline;
        clone.scanCadence = source.scanCadence;
        clone.exposureLevel = source.exposureLevel;
        clone.allowEverythingInProduction = source.allowEverythingInProduction;
        clone.isActive = source.isActive;
        clone.isProduction = source.isProduction;
        clone.orgClassification = source.orgClassification;
        clone.configuredRecordFound = source.configuredRecordFound;
        clone.runtimeOverrideFound = source.runtimeOverrideFound;
        clone.configurationSource = source.configurationSource;
        clone.usingFallback = source.usingFallback;
        clone.warnings = source.warnings == null
            ? new List<String>()
            : new List<String>(source.warnings);
        return clone;
    }

    @TestVisible
    private static void resetEffectiveSettingsCache() {
        cachedSettingsProviderCacheKey = null;
        cachedEffectiveSettings = null;
    }

    private static Map<String, Object> parseSaveRequest(String requestJson) {
        if (String.isBlank(requestJson)) {
            throw new AuraHandledException('A settings request is required.');
        }

        Map<String, Object> request;
        try {
            request = (Map<String, Object>) JSON.deserializeUntyped(
                requestJson
            );
        } catch (Exception ex) {
            throw new AuraHandledException('The settings request was invalid.');
        }

        if (request == null) {
            throw new AuraHandledException('The settings request was invalid.');
        }

        for (String requestField : request.keySet()) {
            if (!ALLOWED_SAVE_FIELDS.contains(requestField)) {
                throw new AuraHandledException(
                    'The settings request contained an unsupported field.'
                );
            }
        }

        return request;
    }

    private static String requireString(
        Map<String, Object> request,
        String fieldName,
        String label
    ) {
        Object rawValue = request.get(fieldName);
        if (
            !(rawValue instanceof String) || String.isBlank((String) rawValue)
        ) {
            throw new AuraHandledException(label + ' is required.');
        }

        return ((String) rawValue).trim();
    }

    private static String requireAllowedValue(
        Map<String, Object> request,
        String fieldName,
        String label,
        Set<String> allowedValues
    ) {
        String rawValue = requireString(request, fieldName, label);
        String canonicalValue = canonicaliseAllowedValue(
            rawValue,
            allowedValues
        );

        if (canonicalValue == null) {
            throw new AuraHandledException(label + ' is invalid.');
        }

        return canonicalValue;
    }

    private static Boolean requireBoolean(
        Map<String, Object> request,
        String fieldName,
        String label
    ) {
        Object rawValue = request.get(fieldName);
        if (!(rawValue instanceof Boolean)) {
            throw new AuraHandledException(label + ' must be true or false.');
        }

        return (Boolean) rawValue;
    }

    private static Boolean optionalBoolean(
        Map<String, Object> request,
        String fieldName
    ) {
        Object rawValue = request.get(fieldName);
        return rawValue instanceof Boolean && (Boolean) rawValue;
    }

    private static Integer requireInteger(
        Map<String, Object> request,
        String fieldName,
        String label
    ) {
        Object rawValue = request.get(fieldName);
        Decimal decimalValue;

        try {
            decimalValue = Decimal.valueOf(String.valueOf(rawValue));
        } catch (Exception ex) {
            throw new AuraHandledException(label + ' must be a whole number.');
        }

        if (decimalValue == null || decimalValue != decimalValue.setScale(0)) {
            throw new AuraHandledException(label + ' must be a whole number.');
        }

        return Integer.valueOf(String.valueOf(decimalValue.setScale(0)));
    }

    private static void validateRetention(
        Integer retentionCompletedScans,
        Integer maxRetentionCompletedScans
    ) {
        if (
            retentionCompletedScans < MIN_RETENTION_COMPLETED_SCANS ||
            retentionCompletedScans > MAX_RETENTION_COMPLETED_SCANS ||
            maxRetentionCompletedScans < MIN_RETENTION_COMPLETED_SCANS ||
            maxRetentionCompletedScans > MAX_RETENTION_COMPLETED_SCANS
        ) {
            throw new AuraHandledException(
                RETENTION_RANGE_MESSAGE +
                ' The compatibility maximum must also be from 1 to 10.'
            );
        }
    }

    private static void saveRuntimeOverride(
        Security_Observatory_Config__c runtimeOverride,
        Boolean allowInsert
    ) {
        List<Security_Observatory_Config__c> existingRecords;
        try {
            existingRecords = [
                SELECT Id, Name
                FROM Security_Observatory_Config__c
                WHERE Name = :DEFAULT_RECORD_NAME
                WITH USER_MODE
                LIMIT 2
            ];
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to access the saved organisation settings.'
            );
        }

        if (existingRecords.size() > 1) {
            throw new AuraHandledException(
                'Multiple saved organisation settings records exist. Resolve the duplicate records before saving.'
            );
        }

        Boolean isInsert = existingRecords.isEmpty();
        if (isInsert && allowInsert != true) {
            throw new AuraHandledException(
                'No saved organisation settings are available to deactivate.'
            );
        }
        enforceRuntimeConfigWriteAccess(isInsert);

        try {
            if (isInsert) {
                runtimeOverride.Name = DEFAULT_RECORD_NAME;
                Database.insert(runtimeOverride, AccessLevel.USER_MODE);
            } else {
                runtimeOverride.Id = existingRecords[0].Id;
                Database.update(runtimeOverride, AccessLevel.USER_MODE);
            }
        } catch (DmlException ex) {
            throw new AuraHandledException(
                'Unable to save the organisation settings.'
            );
        }
    }

    private static void enforceRuntimeConfigWriteAccess(Boolean isInsert) {
        Schema.DescribeSObjectResult objectDescribe = Security_Observatory_Config__c.SObjectType.getDescribe();
        if (
            !objectDescribe.isAccessible() ||
            (isInsert && !objectDescribe.isCreateable()) ||
            (!isInsert && !objectDescribe.isUpdateable())
        ) {
            throw new AuraHandledException(
                'You do not have access to save Security Observatory settings.'
            );
        }

        Map<String, Schema.SObjectField> fieldTokensByApiName = new Map<String, Schema.SObjectField>{
            'Active__c' => Security_Observatory_Config__c.Active__c,
            'DefaultEvidenceLevel__c' => Security_Observatory_Config__c.DefaultEvidenceLevel__c,
            'IntendedScanCadence__c' => Security_Observatory_Config__c.IntendedScanCadence__c,
            'RetentionCompletedScans__c' => Security_Observatory_Config__c.RetentionCompletedScans__c,
            'MaxRetentionCompletedScans__c' => Security_Observatory_Config__c.MaxRetentionCompletedScans__c,
            'PreserveMonthlyBaseline__c' => Security_Observatory_Config__c.PreserveMonthlyBaseline__c,
            'AllowEverythingInProduction__c' => Security_Observatory_Config__c.AllowEverythingInProduction__c
        };
        for (String fieldApiName : fieldTokensByApiName.keySet()) {
            Schema.DescribeFieldResult fieldDescribe = fieldTokensByApiName
                .get(fieldApiName)
                .getDescribe();
            if (
                !fieldDescribe.isAccessible() ||
                (isInsert && !fieldDescribe.isCreateable()) ||
                (!isInsert && !fieldDescribe.isUpdateable())
            ) {
                throw new AuraHandledException(
                    'You do not have field access to save Security Observatory settings.'
                );
            }
        }
    }

    private static EffectiveSettings initialiseResult(
        SecurityOrgClassificationService.OrgClassification orgClassification
    ) {
        EffectiveSettings result = new EffectiveSettings();
        result.retentionCompletedScans = defaultRetentionCompletedScans(
            orgClassification
        );
        result.maxRetentionCompletedScans = DEFAULT_MAX_RETENTION_COMPLETED_SCANS;
        result.preserveMonthlyBaseline = DEFAULT_PRESERVE_MONTHLY_BASELINE;
        result.scanCadence = DEFAULT_SCAN_CADENCE;
        result.exposureLevel = DEFAULT_EXPOSURE_LEVEL;
        result.allowEverythingInProduction = DEFAULT_ALLOW_EVERYTHING_IN_PRODUCTION;
        result.isActive = DEFAULT_IS_ACTIVE;
        result.orgClassification = sanitiseOrgClassification(orgClassification);
        result.isProduction =
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.Production;
        result.configuredRecordFound = false;
        result.runtimeOverrideFound = false;
        result.configurationSource = 'Built-in safe defaults';
        result.usingFallback = false;
        result.warnings = new List<String>();
        return result;
    }

    private static EffectiveSettings resolveEffectiveSettings(
        Security_Observatory_Setting__mdt settingRecord,
        SecurityOrgClassificationService.OrgClassification orgClassification,
        Boolean metadataReadFailed,
        Boolean allowBlankClassificationRetentionDefault
    ) {
        EffectiveSettings result = initialiseResult(orgClassification);

        if (metadataReadFailed) {
            result.usingFallback = true;
            addWarning(
                result,
                'Falling back to default Security Observatory settings because the metadata could not be read.'
            );
            return result;
        }

        if (settingRecord == null) {
            result.usingFallback = true;
            addWarning(
                result,
                'Falling back to default Security Observatory settings because no active Default metadata record was found.'
            );
            return result;
        }

        if (settingRecord.IsActive__c != true) {
            result.usingFallback = true;
            addWarning(
                result,
                'Falling back to default Security Observatory settings because the Default metadata record is inactive.'
            );
            return result;
        }

        result.configuredRecordFound = true;
        applySettingRecord(
            result,
            settingRecord,
            orgClassification,
            allowBlankClassificationRetentionDefault
        );
        return result;
    }

    private static void applySettingRecord(
        EffectiveSettings result,
        Security_Observatory_Setting__mdt settingRecord,
        SecurityOrgClassificationService.OrgClassification orgClassification,
        Boolean allowBlankClassificationRetentionDefault
    ) {
        result.maxRetentionCompletedScans = DEFAULT_MAX_RETENTION_COMPLETED_SCANS;
        result.retentionCompletedScans = resolveRetentionCompletedScans(
            settingRecord.RetentionCompletedScans__c,
            orgClassification,
            result,
            allowBlankClassificationRetentionDefault
        );
        result.preserveMonthlyBaseline = resolveBoolean(
            settingRecord.PreserveMonthlyBaseline__c,
            DEFAULT_PRESERVE_MONTHLY_BASELINE,
            result,
            'PreserveMonthlyBaseline__c'
        );
        result.scanCadence = resolveAllowedValue(
            settingRecord.ScanCadence__c,
            ALLOWED_SCAN_CADENCES,
            DEFAULT_SCAN_CADENCE,
            result,
            'ScanCadence__c'
        );
        result.allowEverythingInProduction = resolveBoolean(
            settingRecord.AllowEverythingInProduction__c,
            DEFAULT_ALLOW_EVERYTHING_IN_PRODUCTION,
            result,
            'AllowEverythingInProduction__c'
        );
        result.exposureLevel = resolveExposureLevel(
            settingRecord.ExposureLevel__c,
            result.allowEverythingInProduction,
            result
        );
        result.isActive = true;
    }

    private static Integer resolveRetentionCompletedScans(
        Decimal rawValue,
        SecurityOrgClassificationService.OrgClassification orgClassification,
        EffectiveSettings result,
        Boolean allowBlankClassificationRetentionDefault
    ) {
        Integer integerValue = toInteger(rawValue);
        Integer defaultValue = defaultRetentionCompletedScans(
            orgClassification
        );

        if (integerValue == null) {
            if (
                rawValue == null &&
                allowBlankClassificationRetentionDefault == true
            ) {
                return defaultValue;
            }

            result.usingFallback = true;
            addWarning(
                result,
                'Recent completed scans to keep was blank. Using the default for this org classification.'
            );
            return defaultValue;
        }

        if (
            integerValue < MIN_RETENTION_COMPLETED_SCANS ||
            integerValue > MAX_RETENTION_COMPLETED_SCANS
        ) {
            result.usingFallback = true;
            addWarning(
                result,
                'Recent completed scans to keep was outside the supported range of 1 to 10. Using the default for this org classification.'
            );
            return defaultValue;
        }

        return integerValue;
    }

    private static Integer defaultRetentionCompletedScans(
        SecurityOrgClassificationService.OrgClassification orgClassification
    ) {
        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.DeveloperEdition
        ) {
            return DEFAULT_DEVELOPER_RETENTION_COMPLETED_SCANS;
        }
        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.Production
        ) {
            return DEFAULT_PRODUCTION_RETENTION_COMPLETED_SCANS;
        }
        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.Sandbox
        ) {
            return DEFAULT_SANDBOX_RETENTION_COMPLETED_SCANS;
        }

        return DEFAULT_UNKNOWN_RETENTION_COMPLETED_SCANS;
    }

    private static Boolean resolveBoolean(
        Boolean rawValue,
        Boolean defaultValue,
        EffectiveSettings result,
        String fieldApiName
    ) {
        if (rawValue != null) {
            return rawValue;
        }

        result.usingFallback = true;
        addWarning(
            result,
            settingFieldLabel(fieldApiName) +
                ' was blank. Defaulting to ' +
                String.valueOf(defaultValue) +
                '.'
        );
        return defaultValue;
    }

    private static String resolveAllowedValue(
        String rawValue,
        Set<String> allowedValues,
        String defaultValue,
        EffectiveSettings result,
        String fieldApiName
    ) {
        String canonicalValue = canonicaliseAllowedValue(
            rawValue,
            allowedValues
        );

        if (canonicalValue != null) {
            return canonicalValue;
        }

        result.usingFallback = true;
        addWarning(
            result,
            settingFieldLabel(fieldApiName) +
                ' was invalid. Defaulting to ' +
                defaultValue +
                '.'
        );
        return defaultValue;
    }

    private static String resolveExposureLevel(
        String rawValue,
        Boolean allowEverythingInProduction,
        EffectiveSettings result
    ) {
        String exposureLevel = resolveAllowedValue(
            rawValue,
            ALLOWED_EXPOSURE_LEVELS,
            DEFAULT_EXPOSURE_LEVEL,
            result,
            'ExposureLevel__c'
        );

        if (
            exposureLevel == 'Everything' &&
            result.orgClassification == 'Unknown'
        ) {
            result.usingFallback = true;
            addWarning(
                result,
                'Exposure level of Everything is unavailable because the org classification could not be confirmed. Defaulting to TopIssues.'
            );
            return DEFAULT_EXPOSURE_LEVEL;
        }

        if (
            exposureLevel == 'Everything' &&
            result.isProduction == true &&
            allowEverythingInProduction != true
        ) {
            result.usingFallback = true;
            addWarning(
                result,
                'Exposure level of Everything is blocked in production unless Allow everything in production is enabled. Defaulting to TopIssues.'
            );
            return DEFAULT_EXPOSURE_LEVEL;
        }

        return exposureLevel;
    }

    private static String canonicaliseAllowedValue(
        String rawValue,
        Set<String> allowedValues
    ) {
        if (
            String.isBlank(rawValue) ||
            allowedValues == null ||
            allowedValues.isEmpty()
        ) {
            return null;
        }

        String trimmedValue = rawValue.trim();

        for (String allowedValue : allowedValues) {
            if (
                allowedValue != null &&
                allowedValue.toLowerCase() == trimmedValue.toLowerCase()
            ) {
                return allowedValue;
            }
        }

        return null;
    }

    private static Boolean equalsCanonicalValue(
        String rawValue,
        String expectedValue
    ) {
        if (String.isBlank(rawValue) || String.isBlank(expectedValue)) {
            return false;
        }

        return rawValue.trim().toLowerCase() ==
            expectedValue.trim().toLowerCase();
    }

    private static Integer toInteger(Decimal rawValue) {
        if (rawValue == null || rawValue != rawValue.setScale(0)) {
            return null;
        }

        return Integer.valueOf(String.valueOf(rawValue.setScale(0)));
    }

    private static Boolean canReadSettingsMetadata() {
        Schema.DescribeSObjectResult objectDescribe = Security_Observatory_Setting__mdt.SObjectType.getDescribe();

        if (!objectDescribe.isAccessible()) {
            return false;
        }

        List<Schema.SObjectField> requiredFields = new List<Schema.SObjectField>{
            Security_Observatory_Setting__mdt.RetentionCompletedScans__c,
            Security_Observatory_Setting__mdt.MaxRetentionCompletedScans__c,
            Security_Observatory_Setting__mdt.PreserveMonthlyBaseline__c,
            Security_Observatory_Setting__mdt.ScanCadence__c,
            Security_Observatory_Setting__mdt.ExposureLevel__c,
            Security_Observatory_Setting__mdt.AllowEverythingInProduction__c,
            Security_Observatory_Setting__mdt.IsActive__c
        };

        for (Schema.SObjectField fieldToken : requiredFields) {
            if (!fieldToken.getDescribe().isAccessible()) {
                return false;
            }
        }

        return true;
    }

    private static SecurityOrgClassificationService.OrgClassification resolveOrgClassification(
        SettingsProvider effectiveProvider
    ) {
        Boolean legacyProductionOverride = effectiveProvider.isProduction();
        if (legacyProductionOverride != null) {
            return legacyProductionOverride
                ? SecurityOrgClassificationService.OrgClassification.Production
                : SecurityOrgClassificationService.OrgClassification.Sandbox;
        }

        SecurityOrgClassificationService.OrgClassification orgClassification = effectiveProvider.getOrgClassification();
        return orgClassification == null
            ? SecurityOrgClassificationService.OrgClassification.Unknown
            : orgClassification;
    }

    private static String sanitiseOrgClassification(
        SecurityOrgClassificationService.OrgClassification orgClassification
    ) {
        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.Production
        ) {
            return 'Production';
        }
        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.Sandbox
        ) {
            return 'Sandbox';
        }
        if (
            orgClassification ==
            SecurityOrgClassificationService.OrgClassification.DeveloperEdition
        ) {
            return 'DeveloperEdition';
        }
        return 'Unknown';
    }

    private static void addWarning(
        EffectiveSettings result,
        String warningMessage
    ) {
        if (
            result == null ||
            String.isBlank(warningMessage) ||
            result.warnings.size() >= MAX_WARNINGS
        ) {
            return;
        }

        result.warnings.add(warningMessage);
    }

    private static String settingFieldLabel(String fieldApiName) {
        if (fieldApiName == 'PreserveMonthlyBaseline__c') {
            return 'Preserve monthly comparison baselines';
        }
        if (fieldApiName == 'ScanCadence__c') {
            return 'Intended scan cadence';
        }
        if (fieldApiName == 'AllowEverythingInProduction__c') {
            return 'Allow everything in production';
        }
        if (fieldApiName == 'ExposureLevel__c') {
            return 'Exposure level';
        }
        if (fieldApiName == 'RetentionCompletedScans__c') {
            return 'Recent completed scans to keep';
        }
        if (fieldApiName == 'MaxRetentionCompletedScans__c') {
            return 'Maximum recent completed scans allowed';
        }
        return 'Configuration value';
    }

    private class SettingsConfigurationException extends Exception {
    }
}
