public inherited sharing class SecurityScheduledScanService {
    private static final String DEFAULT_RECORD_NAME = 'Default';
    @TestVisible
    private static final String JOB_NAME = 'Security Observatory Scheduled Scan';
    private static final String MANAGE_SETTINGS_PERMISSION = 'Security_Observatory_Manage_Settings';
    private static final String MANAGE_DENIED_MESSAGE = 'You do not have permission to manage Security Observatory scheduled scans.';
    private static final String SCHEDULE_RUN_DENIED_MESSAGE = 'Scheduled scans require a user who can run Security Observatory scans.';
    private static final String SCHEDULE_RUN_REMOVED_MESSAGE = 'Scheduled scan user no longer has scan execution permission.';
    private static final String SCHEDULE_SETUP_REQUIRED_MESSAGE = 'Complete Security Observatory setup and verify the Tooling connection before scheduled scans can run.';
    private static final String DEFAULT_FREQUENCY_PRESET = 'Weekly';
    private static final Integer MAX_MESSAGE_LENGTH = 255;
    private static final Set<String> ALLOWED_FREQUENCY_PRESETS = new Set<String>{
        'Weekly',
        'Monthly'
    };
    private static final Set<String> ACTIVE_JOB_STATES = new Set<String>{
        'WAITING',
        'ACQUIRED',
        'EXECUTING'
    };
    private static final List<Schema.SObjectField> SCHEDULE_FIELDS = new List<Schema.SObjectField>{
        Security_Observatory_Config__c.ScheduledScansEnabled__c,
        Security_Observatory_Config__c.ScheduledScanFrequency__c,
        Security_Observatory_Config__c.ScheduledScanLastRunAt__c,
        Security_Observatory_Config__c.ScheduledScanLastOutcome__c,
        Security_Observatory_Config__c.ScheduledScanLastErrorClass__c,
        Security_Observatory_Config__c.ScheduledScanLastMessage__c
    };
    private static final List<Schema.SObjectField> REQUIRED_CONFIG_FIELDS = new List<Schema.SObjectField>{
        Security_Observatory_Config__c.Active__c,
        Security_Observatory_Config__c.DefaultEvidenceLevel__c,
        Security_Observatory_Config__c.IntendedScanCadence__c,
        Security_Observatory_Config__c.RetentionCompletedScans__c,
        Security_Observatory_Config__c.MaxRetentionCompletedScans__c,
        Security_Observatory_Config__c.PreserveMonthlyBaseline__c,
        Security_Observatory_Config__c.AllowEverythingInProduction__c
    };

    @TestVisible
    private static SchedulerGateway schedulerGateway = new SchedulerGateway();
    @TestVisible
    private static List<String> scheduledChecksRequestedForTest;
    @TestVisible
    private static Boolean forceScheduledStartFailureForTest = false;

    public class ScheduleStatus {
        @AuraEnabled
        public Boolean enabled;
        @AuraEnabled
        public String frequencyPreset;
        @AuraEnabled
        public Datetime nextRun;
        @AuraEnabled
        public Datetime lastRun;
        @AuraEnabled
        public String lastOutcome;
        @AuraEnabled
        public String lastErrorClassification;
        @AuraEnabled
        public String statusLabel;
        @AuraEnabled
        public String message;
        @AuraEnabled
        public String warningMessage;
        @AuraEnabled
        public Boolean canManage;
        @AuraEnabled
        public Boolean hasScheduledJob;
    }

    @TestVisible
    private class ScheduledJobSnapshot {
        @TestVisible
        String jobId;
        @TestVisible
        Datetime nextFireTime;
        @TestVisible
        String state;
        @TestVisible
        String cronExpression;
    }

    @TestVisible
    private virtual with sharing class SchedulerGateway {
        protected virtual String scheduleJob(
            String jobName,
            String cronExpression
        ) {
            return System.schedule(
                jobName,
                cronExpression,
                new SecurityScheduledScanSchedulable()
            );
        }

        protected virtual void abortJob(String jobId) {
            if (String.isBlank(jobId)) {
                return;
            }

            System.abortJob((Id) jobId);
        }

        protected virtual List<ScheduledJobSnapshot> getJobsByName(
            String jobName
        ) {
            List<ScheduledJobSnapshot> snapshots = new List<ScheduledJobSnapshot>();

            for (CronTrigger triggerRecord : [
                SELECT Id, CronExpression, NextFireTime, State
                FROM CronTrigger
                WHERE CronJobDetail.Name = :jobName AND State != 'DELETED'
                WITH USER_MODE
                ORDER BY CreatedDate DESC
                LIMIT 10
            ]) {
                ScheduledJobSnapshot snapshot = new ScheduledJobSnapshot();
                snapshot.jobId = String.valueOf(triggerRecord.Id);
                snapshot.nextFireTime = triggerRecord.NextFireTime;
                snapshot.state = triggerRecord.State;
                snapshot.cronExpression = triggerRecord.CronExpression;
                snapshots.add(snapshot);
            }

            return snapshots;
        }
    }

    public static ScheduleStatus getScheduleStatus(Boolean canManage) {
        Security_Observatory_Config__c configRecord = loadRuntimeConfig();
        List<ScheduledJobSnapshot> jobs = getScheduledJobs();
        ScheduledJobSnapshot activeJob = findActiveJob(jobs);
        Security_Scan__c latestScheduledScan = getLatestScheduledScan();

        ScheduleStatus status = new ScheduleStatus();
        status.enabled =
            configRecord != null &&
            configRecord.ScheduledScansEnabled__c == true;
        status.frequencyPreset = resolvePreset(
            configRecord == null ? null : configRecord.ScheduledScanFrequency__c
        );
        status.nextRun = status.enabled && activeJob != null
            ? activeJob.nextFireTime
            : null;
        status.hasScheduledJob = activeJob != null;
        status.canManage = canManage == true;
        status.lastRun = resolveLastRun(configRecord, latestScheduledScan);
        status.lastOutcome = resolveLastOutcome(
            configRecord,
            latestScheduledScan
        );
        status.lastErrorClassification = String.isBlank(
                configRecord == null
                    ? null
                    : configRecord.ScheduledScanLastErrorClass__c
            )
            ? 'None'
            : configRecord.ScheduledScanLastErrorClass__c;
        status.message = resolveStatusMessage(
            configRecord,
            latestScheduledScan
        );
        status.warningMessage = resolveWarningMessage(status);
        status.statusLabel = resolveStatusLabel(status);
        return status;
    }

    public static ScheduleStatus enableOrUpdateSchedule(
        String frequencyPreset
    ) {
        enforceSettingsManagementAccess();
        enforceScheduledScanRunAccess();
        SecurityScanService.enforceFirstRunSetupReadiness();
        String preset = requirePreset(frequencyPreset);
        String scheduledJobId;

        try {
            abortScheduledJobs();
            scheduledJobId = schedulerGateway.scheduleJob(
                JOB_NAME,
                getCronExpressionForPreset(preset)
            );

            Security_Observatory_Config__c runtimeConfig = buildRuntimeConfigForSave(
                loadRuntimeConfig()
            );
            runtimeConfig.ScheduledScansEnabled__c = true;
            runtimeConfig.ScheduledScanFrequency__c = preset;
            runtimeConfig.ScheduledScanLastErrorClass__c = 'None';
            runtimeConfig.ScheduledScanLastMessage__c = sanitiseMessage(
                'Scheduled scans enabled with the ' + preset + ' preset.',
                'Scheduled scans enabled.'
            );

            saveRuntimeConfig(runtimeConfig, true);
            return getScheduleStatus(true);
        } catch (AuraHandledException handledException) {
            if (!String.isBlank(scheduledJobId)) {
                abortJobBestEffort(scheduledJobId);
            }
            throw handledException;
        } catch (Exception ex) {
            if (!String.isBlank(scheduledJobId)) {
                abortJobBestEffort(scheduledJobId);
            }
            throw new AuraHandledException(
                'Unable to update scheduled scan configuration.'
            );
        }
    }

    public static ScheduleStatus disableSchedule() {
        enforceSettingsManagementAccess();

        try {
            abortScheduledJobs();
            Security_Observatory_Config__c runtimeConfig = buildRuntimeConfigForSave(
                loadRuntimeConfig()
            );
            runtimeConfig.ScheduledScansEnabled__c = false;
            runtimeConfig.ScheduledScanFrequency__c = resolvePreset(
                runtimeConfig.ScheduledScanFrequency__c
            );
            runtimeConfig.ScheduledScanLastErrorClass__c = 'None';
            runtimeConfig.ScheduledScanLastMessage__c = 'Scheduled scans disabled.';
            saveRuntimeConfig(runtimeConfig, true);
            return getScheduleStatus(true);
        } catch (AuraHandledException handledException) {
            throw handledException;
        } catch (Exception ex) {
            throw new AuraHandledException(
                'Unable to disable scheduled scans right now.'
            );
        }
    }

    public static ScheduleStatus runScheduledScan() {
        Security_Observatory_Config__c configRecord = loadRuntimeConfig();

        if (
            configRecord == null ||
            configRecord.ScheduledScansEnabled__c != true
        ) {
            recordScheduledOutcome(
                'Skipped',
                'Skipped',
                'Scheduled scans are disabled.'
            );
            return getScheduleStatus(false);
        }

        if (!SecurityScanService.canRunScan()) {
            recordScheduledOutcome(
                'Error',
                'Error',
                SCHEDULE_RUN_REMOVED_MESSAGE
            );
            return getScheduleStatus(false);
        }

        try {
            SecurityScanService.enforceFirstRunSetupReadiness();
        } catch (Exception setupRequiredException) {
            recordScheduledOutcome(
                'Error',
                'Error',
                SCHEDULE_SETUP_REQUIRED_MESSAGE
            );
            return getScheduleStatus(false);
        }

        if (SecurityScanService.hasBlockingInProgressScan()) {
            recordScheduledOutcome(
                'Skipped',
                'Skipped',
                SecurityScanService.SCAN_OVERLAP_MESSAGE
            );
            return getScheduleStatus(false);
        }

        try {
            if (
                Test.isRunningTest() &&
                forceScheduledStartFailureForTest == true
            ) {
                throw new ForcedScheduledScanException(
                    'Forced scheduled scan start failure for test.'
                );
            }

            SecurityScanService.startScan(
                'Scheduled',
                Test.isRunningTest() && scheduledChecksRequestedForTest != null
                    ? scheduledChecksRequestedForTest
                    : null
            );
            recordScheduledOutcome('Queued', 'None', 'Scheduled scan queued.');
        } catch (Exception ex) {
            recordScheduledOutcome(
                'Error',
                'Error',
                'Scheduled scan could not be queued safely.'
            );
        }

        return getScheduleStatus(false);
    }

    @TestVisible
    private static String getCronExpressionForPreset(String frequencyPreset) {
        String preset = requirePreset(frequencyPreset);

        if (preset == 'Weekly') {
            return '0 0 3 ? * SUN *';
        }

        if (preset == 'Monthly') {
            return '0 0 3 1 * ? *';
        }

        throw new AuraHandledException('Scheduled scan frequency is invalid.');
    }

    private static void enforceSettingsManagementAccess() {
        if (FeatureManagement.checkPermission(MANAGE_SETTINGS_PERMISSION)) {
            return;
        }

        throw new AuraHandledException(MANAGE_DENIED_MESSAGE);
    }

    private static void enforceScheduledScanRunAccess() {
        if (SecurityScanService.canRunScan()) {
            return;
        }

        throw new AuraHandledException(SCHEDULE_RUN_DENIED_MESSAGE);
    }

    private static Security_Observatory_Config__c loadRuntimeConfig() {
        List<Security_Observatory_Config__c> configs = [
            SELECT
                Id,
                Name,
                ScheduledScansEnabled__c,
                ScheduledScanFrequency__c,
                ScheduledScanLastRunAt__c,
                ScheduledScanLastOutcome__c,
                ScheduledScanLastErrorClass__c,
                ScheduledScanLastMessage__c
            FROM Security_Observatory_Config__c
            WHERE Name = :DEFAULT_RECORD_NAME
            WITH USER_MODE
            ORDER BY LastModifiedDate DESC
            LIMIT 2
        ];

        if (configs.size() > 1) {
            throw new AuraHandledException(
                'Multiple Default runtime settings records exist. Resolve the duplicate records before managing scheduled scans.'
            );
        }

        return configs.isEmpty() ? null : configs[0];
    }

    private static Security_Observatory_Config__c buildRuntimeConfigForSave(
        Security_Observatory_Config__c existingConfig
    ) {
        Security_Observatory_Config__c runtimeConfig = new Security_Observatory_Config__c();

        if (existingConfig != null) {
            runtimeConfig.Id = existingConfig.Id;
            runtimeConfig.ScheduledScanFrequency__c = resolvePreset(
                existingConfig.ScheduledScanFrequency__c
            );
            return runtimeConfig;
        }

        SecurityObservatorySettingsService.EffectiveSettings effectiveSettings = SecurityObservatorySettingsService.getEffectiveSettings();
        runtimeConfig.Name = DEFAULT_RECORD_NAME;
        runtimeConfig.Active__c = false;
        runtimeConfig.DefaultEvidenceLevel__c = effectiveSettings.exposureLevel;
        runtimeConfig.IntendedScanCadence__c = effectiveSettings.scanCadence;
        runtimeConfig.RetentionCompletedScans__c = effectiveSettings.retentionCompletedScans;
        runtimeConfig.MaxRetentionCompletedScans__c = effectiveSettings.maxRetentionCompletedScans;
        runtimeConfig.PreserveMonthlyBaseline__c = effectiveSettings.preserveMonthlyBaseline;
        runtimeConfig.AllowEverythingInProduction__c = effectiveSettings.allowEverythingInProduction;
        runtimeConfig.ScheduledScanFrequency__c = DEFAULT_FREQUENCY_PRESET;
        return runtimeConfig;
    }

    private static void saveRuntimeConfig(
        Security_Observatory_Config__c runtimeConfig,
        Boolean enforceUserMode
    ) {
        Boolean isInsert = runtimeConfig.Id == null;

        if (enforceUserMode == true) {
            enforceRuntimeConfigWriteAccess(isInsert);
        }

        if (isInsert) {
            if (enforceUserMode == true) {
                Database.insert(runtimeConfig, AccessLevel.USER_MODE);
            } else {
                Database.insert(runtimeConfig, AccessLevel.USER_MODE);
            }
            return;
        }

        if (enforceUserMode == true) {
            Database.update(runtimeConfig, AccessLevel.USER_MODE);
        } else {
            Database.update(runtimeConfig, AccessLevel.USER_MODE);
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
                'You do not have access to save Security Observatory scheduled scans.'
            );
        }

        List<Schema.SObjectField> fieldTokens = new List<Schema.SObjectField>();
        fieldTokens.addAll(SCHEDULE_FIELDS);

        if (isInsert) {
            fieldTokens.addAll(REQUIRED_CONFIG_FIELDS);
        }

        for (Schema.SObjectField fieldToken : fieldTokens) {
            Schema.DescribeFieldResult fieldDescribe = fieldToken.getDescribe();
            if (
                !fieldDescribe.isAccessible() ||
                (isInsert && !fieldDescribe.isCreateable()) ||
                (!isInsert && !fieldDescribe.isUpdateable())
            ) {
                throw new AuraHandledException(
                    'You do not have field access to save Security Observatory scheduled scans.'
                );
            }
        }
    }

    private static void recordScheduledOutcome(
        String outcome,
        String errorClassification,
        String message
    ) {
        try {
            Security_Observatory_Config__c runtimeConfig = buildRuntimeConfigForSave(
                loadRuntimeConfig()
            );
            runtimeConfig.ScheduledScanLastRunAt__c = System.now();
            runtimeConfig.ScheduledScanLastOutcome__c = normaliseOutcome(
                outcome
            );
            runtimeConfig.ScheduledScanLastErrorClass__c = normaliseErrorClass(
                errorClassification
            );
            runtimeConfig.ScheduledScanLastMessage__c = sanitiseMessage(
                message,
                'Scheduled scan outcome recorded.'
            );
            saveRuntimeConfig(runtimeConfig, false);
        } catch (Exception ignoredException) {
            // Scheduled status persistence is best-effort and stores no secrets.
        }
    }

    private static List<ScheduledJobSnapshot> getScheduledJobs() {
        return schedulerGateway == null
            ? new List<ScheduledJobSnapshot>()
            : schedulerGateway.getJobsByName(JOB_NAME);
    }

    private static ScheduledJobSnapshot findActiveJob(
        List<ScheduledJobSnapshot> jobs
    ) {
        if (jobs == null) {
            return null;
        }

        for (ScheduledJobSnapshot job : jobs) {
            if (
                job != null &&
                !String.isBlank(job.state) &&
                ACTIVE_JOB_STATES.contains(job.state.toUpperCase())
            ) {
                return job;
            }
        }

        return null;
    }

    private static void abortScheduledJobs() {
        for (ScheduledJobSnapshot job : getScheduledJobs()) {
            if (job != null && !String.isBlank(job.jobId)) {
                schedulerGateway.abortJob(job.jobId);
            }
        }
    }

    private static void abortJobBestEffort(String jobId) {
        try {
            schedulerGateway.abortJob(jobId);
        } catch (Exception ignoredException) {
            // Nothing useful or safe to expose here.
        }
    }

    private static Security_Scan__c getLatestScheduledScan() {
        List<Security_Scan__c> scans = [
            SELECT ScanStatus__c, StartedAt__c, CompletedAt__c, Summary__c
            FROM Security_Scan__c
            WHERE ScanType__c = 'Scheduled'
            WITH USER_MODE
            ORDER BY StartedAt__c DESC NULLS LAST, CreatedDate DESC
            LIMIT 1
        ];

        return scans.isEmpty() ? null : scans[0];
    }

    private static Datetime resolveLastRun(
        Security_Observatory_Config__c configRecord,
        Security_Scan__c latestScheduledScan
    ) {
        Datetime configLastRun = configRecord == null
            ? null
            : configRecord.ScheduledScanLastRunAt__c;
        Datetime scanLastRun = latestScheduledScan == null
            ? null
            : latestScheduledScan.StartedAt__c;

        if (configLastRun == null) {
            return scanLastRun;
        }

        if (scanLastRun == null || configLastRun >= scanLastRun) {
            return configLastRun;
        }

        return scanLastRun;
    }

    private static String resolveLastOutcome(
        Security_Observatory_Config__c configRecord,
        Security_Scan__c latestScheduledScan
    ) {
        Datetime configLastRun = configRecord == null
            ? null
            : configRecord.ScheduledScanLastRunAt__c;

        if (
            latestScheduledScan != null &&
            (configLastRun == null ||
            latestScheduledScan.StartedAt__c >= configLastRun)
        ) {
            return normaliseScanStatus(latestScheduledScan.ScanStatus__c);
        }

        return normaliseOutcome(
            configRecord == null
                ? null
                : configRecord.ScheduledScanLastOutcome__c
        );
    }

    private static String resolveStatusMessage(
        Security_Observatory_Config__c configRecord,
        Security_Scan__c latestScheduledScan
    ) {
        Datetime configLastRun = configRecord == null
            ? null
            : configRecord.ScheduledScanLastRunAt__c;

        if (
            latestScheduledScan != null &&
            !String.isBlank(latestScheduledScan.Summary__c) &&
            (configLastRun == null ||
            latestScheduledScan.StartedAt__c >= configLastRun)
        ) {
            return sanitiseMessage(
                latestScheduledScan.Summary__c,
                'Latest scheduled scan status is available.'
            );
        }

        return sanitiseMessage(
            configRecord == null
                ? null
                : configRecord.ScheduledScanLastMessage__c,
            'Scheduled scans have not run yet.'
        );
    }

    private static String resolveWarningMessage(ScheduleStatus status) {
        if (status == null) {
            return null;
        }

        if (status.enabled == true && status.hasScheduledJob != true) {
            return 'Scheduled scans are enabled, but the scheduled Apex job was not found. Save the schedule again or disable it.';
        }

        if (status.enabled == true) {
            return 'Scheduled scans reuse the existing read-only scan path and the latest 3 completed-scan retention cap.';
        }

        return null;
    }

    private static String resolveStatusLabel(ScheduleStatus status) {
        if (status == null || status.enabled != true) {
            return 'Disabled';
        }

        if (status.hasScheduledJob == true) {
            return 'Enabled';
        }

        return 'Enabled - job not found';
    }

    private static String requirePreset(String rawValue) {
        String preset = canonicalisePreset(rawValue);

        if (preset == null) {
            throw new AuraHandledException(
                'Scheduled scan frequency is invalid.'
            );
        }

        return preset;
    }

    private static String resolvePreset(String rawValue) {
        String preset = canonicalisePreset(rawValue);
        return preset == null ? DEFAULT_FREQUENCY_PRESET : preset;
    }

    private static String canonicalisePreset(String rawValue) {
        if (String.isBlank(rawValue)) {
            return null;
        }

        String trimmedValue = rawValue.trim();
        for (String allowedPreset : ALLOWED_FREQUENCY_PRESETS) {
            if (allowedPreset.toLowerCase() == trimmedValue.toLowerCase()) {
                return allowedPreset;
            }
        }

        return null;
    }

    private static String normaliseOutcome(String rawOutcome) {
        if (String.isBlank(rawOutcome)) {
            return 'Not Run';
        }

        for (
            String allowedOutcome : new Set<String>{
                'Not Run',
                'Queued',
                'Skipped',
                'Error',
                'Unknown'
            }
        ) {
            if (
                allowedOutcome.toLowerCase() == rawOutcome.trim().toLowerCase()
            ) {
                return allowedOutcome;
            }
        }

        return 'Unknown';
    }

    private static String normaliseScanStatus(String rawStatus) {
        if (String.isBlank(rawStatus)) {
            return 'Unknown';
        }

        String trimmedStatus = rawStatus.trim();
        for (
            String allowedStatus : new Set<String>{
                'Queued',
                'Running',
                'Completed',
                'Completed With Warnings',
                'Failed'
            }
        ) {
            if (allowedStatus.toLowerCase() == trimmedStatus.toLowerCase()) {
                return allowedStatus;
            }
        }

        return 'Unknown';
    }

    private static String normaliseErrorClass(String rawErrorClass) {
        if (String.isBlank(rawErrorClass)) {
            return 'None';
        }

        for (
            String allowedClass : new Set<String>{
                'None',
                'Skipped',
                'Error',
                'Unknown'
            }
        ) {
            if (
                allowedClass.toLowerCase() == rawErrorClass.trim().toLowerCase()
            ) {
                return allowedClass;
            }
        }

        return 'Unknown';
    }

    private static String sanitiseMessage(String message, String fallback) {
        String safeMessage = String.isBlank(message) ? fallback : message;
        safeMessage = safeMessage == null ? '' : safeMessage;
        safeMessage = safeMessage
            .replace('\r', ' ')
            .replace('\n', ' ')
            .replace('\t', ' ')
            .replace('<', ' ')
            .replace('>', ' ')
            .trim();

        while (safeMessage.contains('  ')) {
            safeMessage = safeMessage.replace('  ', ' ');
        }

        safeMessage = SecurityIpAddressSanitizer.redact(safeMessage);

        String lowerMessage = safeMessage.toLowerCase();
        for (
            String forbiddenTerm : new List<String>{
                'access token',
                'refresh token',
                'session id',
                'session_id',
                'authorization',
                'auth header',
                'bearer ',
                'password',
                'secret',
                'private key',
                'certificate body',
                'raw response',
                'raw body'
            }
        ) {
            if (lowerMessage.contains(forbiddenTerm)) {
                safeMessage = fallback;
                break;
            }
        }

        if (safeMessage.length() > MAX_MESSAGE_LENGTH) {
            safeMessage = safeMessage.substring(0, MAX_MESSAGE_LENGTH);
        }

        return safeMessage;
    }

    private class ForcedScheduledScanException extends Exception {
    }
}
