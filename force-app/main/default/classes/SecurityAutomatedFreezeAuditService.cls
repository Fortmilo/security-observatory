public inherited sharing class SecurityAutomatedFreezeAuditService {
    private static final Integer LOOKBACK_HOURS = 24;
    private static final Integer MAX_AUDIT_ROWS = 50;
    private static final String AUTOMATED_PROCESS_LABEL = 'Automated Process';
    private static final String UNKNOWN_SECTION_LABEL = 'Unknown';
    private static final String DEFAULT_CAVEAT_MESSAGE = 'Live Setup Audit Trail view. No rows are stored. Source event cause is not inferred.';

    @TestVisible
    private static List<AuditSnapshot> testAuditSnapshots;
    @TestVisible
    private static Boolean forceUnavailable;
    @TestVisible
    private static String forcedUnavailableReason;
    @TestVisible
    private static Boolean forceUnexpectedFailure;

    private class AutomatedFreezeAuditUnavailableException extends Exception {
    }

    public class AutomatedFreezeAuditRow {
        @AuraEnabled
        public Datetime observedAt;
        @AuraEnabled
        public String observedAtDisplay;
        @AuraEnabled
        public String user;
        @AuraEnabled
        public String action;
        @AuraEnabled
        public String section;
    }

    public class AutomatedFreezeAuditResponse {
        @AuraEnabled
        public Datetime generatedAt;
        @AuraEnabled
        public String generatedAtDisplay;
        @AuraEnabled
        public Integer lookbackHours;
        @AuraEnabled
        public List<AutomatedFreezeAuditRow> rows;
        @AuraEnabled
        public Boolean isUnavailable;
        @AuraEnabled
        public String unavailableReason;
        @AuraEnabled
        public String caveatMessage;
    }

    @TestVisible
    public class AuditSnapshot {
        public Datetime createdDate;
        public String action;
        public String displayText;
        public String section;
        public String createdByName;
        public String createdByUsername;
    }

    public static AutomatedFreezeAuditResponse getAutomatedFreezeAuditRows() {
        AutomatedFreezeAuditResponse response = buildBaseResponse();

        try {
            for (AuditSnapshot snapshot : getAuditSnapshots()) {
                if (!isMatchingAutomatedFreeze(snapshot)) {
                    continue;
                }

                response.rows.add(buildRow(snapshot));

                if (response.rows.size() >= MAX_AUDIT_ROWS) {
                    break;
                }
            }
        } catch (AutomatedFreezeAuditUnavailableException unavailableException) {
            response.isUnavailable = true;
            response.unavailableReason = sanitiseAuditText(
                unavailableException.getMessage()
            );
        } catch (Exception unexpectedException) {
            response.isUnavailable = true;
            response.unavailableReason = 'Setup Audit Trail is temporarily unavailable.';
        }

        return response;
    }

    @TestVisible
    private static void resetTestOverrides() {
        testAuditSnapshots = null;
        forceUnavailable = false;
        forcedUnavailableReason = null;
        forceUnexpectedFailure = false;
    }

    private static AutomatedFreezeAuditResponse buildBaseResponse() {
        AutomatedFreezeAuditResponse response = new AutomatedFreezeAuditResponse();
        response.generatedAt = System.now();
        response.generatedAtDisplay = formatDateTime(response.generatedAt);
        response.lookbackHours = LOOKBACK_HOURS;
        response.rows = new List<AutomatedFreezeAuditRow>();
        response.isUnavailable = false;
        response.caveatMessage = DEFAULT_CAVEAT_MESSAGE;
        return response;
    }

    private static List<AuditSnapshot> getAuditSnapshots() {
        if (Test.isRunningTest() && forceUnexpectedFailure == true) {
            throw new IllegalArgumentException('Forced unexpected failure.');
        }

        if (Test.isRunningTest() && forceUnavailable == true) {
            throw new AutomatedFreezeAuditUnavailableException(
                String.isBlank(forcedUnavailableReason)
                    ? 'Setup Audit Trail is not safely available.'
                    : forcedUnavailableReason
            );
        }

        if (Test.isRunningTest() && testAuditSnapshots != null) {
            return testAuditSnapshots;
        }

        Map<String, Schema.SObjectType> objectMap = Schema.getGlobalDescribe();
        if (!objectMap.containsKey('SetupAuditTrail')) {
            throw new AutomatedFreezeAuditUnavailableException(
                'Setup Audit Trail is not safely available.'
            );
        }

        Map<String, Schema.SObjectField> fieldMap = objectMap.get(
                'SetupAuditTrail'
            )
            .getDescribe()
            .fields.getMap();

        if (!fieldMap.containsKey('CreatedDate')) {
            throw new AutomatedFreezeAuditUnavailableException(
                'Setup Audit Trail date fields are not safely available.'
            );
        }

        if (!fieldMap.containsKey('CreatedById')) {
            throw new AutomatedFreezeAuditUnavailableException(
                'Setup Audit Trail actor details are not safely available.'
            );
        }

        Boolean hasActionField = fieldMap.containsKey('Action');
        Boolean hasDisplayField = fieldMap.containsKey('Display');

        if (!hasActionField && !hasDisplayField) {
            throw new AutomatedFreezeAuditUnavailableException(
                'Setup Audit Trail freeze indicators are not safely available.'
            );
        }

        List<String> selectedFields = new List<String>{
            'CreatedDate',
            'CreatedById'
        };
        addFieldIfAvailable(selectedFields, fieldMap, 'Action');
        addFieldIfAvailable(selectedFields, fieldMap, 'Display');
        addFieldIfAvailable(selectedFields, fieldMap, 'Section');

        Datetime cutoff = getLookbackCutoff();
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM SetupAuditTrail WHERE CreatedDate >= :cutoff' +
            ' ORDER BY CreatedDate DESC LIMIT ' +
            String.valueOf(MAX_AUDIT_ROWS);
        List<SObject> rows = Database.queryWithBinds(
            queryText,
            new Map<String, Object>{ 'cutoff' => cutoff },
            AccessLevel.USER_MODE
        );
        Set<Id> createdByIds = new Set<Id>();

        for (SObject row : rows) {
            Id createdById = readId(row, 'CreatedById');

            if (createdById != null) {
                createdByIds.add(createdById);
            }
        }

        Map<Id, User> usersById = new Map<Id, User>();

        if (!createdByIds.isEmpty()) {
            usersById = new Map<Id, User>(
                [
                    SELECT Id, Name, Username
                    FROM User
                    WHERE Id IN :createdByIds
                    WITH USER_MODE
                ]
            );
        }

        List<AuditSnapshot> snapshots = new List<AuditSnapshot>();

        for (SObject row : rows) {
            AuditSnapshot snapshot = new AuditSnapshot();
            snapshot.createdDate = readDatetime(row, 'CreatedDate');
            snapshot.action = sanitiseAuditText(readString(row, 'Action'));
            snapshot.displayText = sanitiseAuditText(
                readString(row, 'Display')
            );
            snapshot.section = sanitiseAuditText(readString(row, 'Section'));
            User createdByUser = usersById.get(readId(row, 'CreatedById'));
            snapshot.createdByName = createdByUser == null
                ? null
                : createdByUser.Name;
            snapshot.createdByUsername = createdByUser == null
                ? null
                : createdByUser.Username;
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    private static AutomatedFreezeAuditRow buildRow(AuditSnapshot snapshot) {
        AutomatedFreezeAuditRow row = new AutomatedFreezeAuditRow();
        row.observedAt = snapshot.createdDate;
        row.observedAtDisplay = formatDateTime(snapshot.createdDate);
        row.user = AUTOMATED_PROCESS_LABEL;
        row.action = buildActionDisplay(snapshot);
        row.section = String.isBlank(snapshot.section)
            ? UNKNOWN_SECTION_LABEL
            : snapshot.section;
        return row;
    }

    private static Boolean isMatchingAutomatedFreeze(AuditSnapshot snapshot) {
        return isWithinLookback(snapshot) &&
            isAutomatedProcessActor(snapshot) &&
            hasFreezeSignal(snapshot) &&
            hasAllowedSection(snapshot);
    }

    private static Boolean isWithinLookback(AuditSnapshot snapshot) {
        return snapshot != null &&
            snapshot.createdDate != null &&
            snapshot.createdDate >= getLookbackCutoff();
    }

    private static Boolean isAutomatedProcessActor(AuditSnapshot snapshot) {
        String actorText =
            compactNormalised(
                snapshot == null ? null : snapshot.createdByName
            ) +
            ' ' +
            compactNormalised(
                snapshot == null ? null : snapshot.createdByUsername
            );
        return actorText.contains('automatedprocess');
    }

    private static Boolean hasFreezeSignal(AuditSnapshot snapshot) {
        String signalText = getFreezeSignalText(snapshot);
        return signalText.contains('frozeuseraccount') ||
            signalText.contains('frozeuser') ||
            signalText.contains('freezeuser') ||
            (signalText.contains('freeze') && signalText.contains('user')) ||
            (signalText.contains('froze') && signalText.contains('user'));
    }

    private static Boolean hasAllowedSection(AuditSnapshot snapshot) {
        return String.isBlank(snapshot == null ? null : snapshot.section) ||
            normalise(snapshot.section).contains('manage users');
    }

    private static String buildActionDisplay(AuditSnapshot snapshot) {
        String actionCandidate = sanitiseAuditText(
            snapshot == null ? null : snapshot.action
        );
        String displayCandidate = sanitiseAuditText(
            snapshot == null ? null : snapshot.displayText
        );

        if (hasFreezeSignal(buildSignalSnapshot(actionCandidate, null))) {
            return actionCandidate;
        }

        if (hasFreezeSignal(buildSignalSnapshot(displayCandidate, null))) {
            return displayCandidate;
        }

        return firstNonBlank(
            actionCandidate,
            displayCandidate,
            'Froze user account'
        );
    }

    private static AuditSnapshot buildSignalSnapshot(
        String action,
        String display
    ) {
        AuditSnapshot snapshot = new AuditSnapshot();
        snapshot.action = action;
        snapshot.displayText = display;
        return snapshot;
    }

    private static String getFreezeSignalText(AuditSnapshot snapshot) {
        return compactNormalised(
            String.valueOf(snapshot == null ? null : snapshot.action) +
                ' ' +
                String.valueOf(snapshot == null ? null : snapshot.displayText)
        );
    }

    private static Datetime getLookbackCutoff() {
        return System.now().addHours(-LOOKBACK_HOURS);
    }

    private static String formatDateTime(Datetime value) {
        return value == null ? null : value.format('dd/MM/yyyy, HH:mm:ss z');
    }

    private static void addFieldIfAvailable(
        List<String> selectedFields,
        Map<String, Schema.SObjectField> fieldMap,
        String fieldName
    ) {
        if (fieldMap.containsKey(fieldName)) {
            selectedFields.add(fieldName);
        }
    }

    private static String readString(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : String.valueOf(value);
        } catch (Exception ex) {
            return null;
        }
    }

    private static Id readId(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : (Id) value;
        } catch (Exception ex) {
            return null;
        }
    }

    private static Datetime readDatetime(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : (Datetime) value;
        } catch (Exception ex) {
            return null;
        }
    }

    private static String sanitiseAuditText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String output = value.trim();
        output = output.replaceAll('(?i)access[_-]?token', '[redacted]');
        output = output.replaceAll('(?i)refresh[_-]?token', '[redacted]');
        output = output.replaceAll('(?i)session[_-]?id', '[redacted]');
        output = output.replaceAll('(?i)client[_-]?secret', '[redacted]');
        output = output.replaceAll('(?i)password', '[redacted]');
        output = output.replaceAll('(?i)-+BEGIN [A-Z0-9 ]+-+', '[redacted]');
        output = output.replaceAll('(?i)-+END [A-Z0-9 ]+-+', '[redacted]');
        output = output.replaceAll('(?i)private[_-]?key', '[redacted]');
        return output.left(255);
    }

    private static String firstNonBlank(
        String firstValue,
        String secondValue,
        String fallbackValue
    ) {
        if (!String.isBlank(firstValue)) {
            return firstValue;
        }

        if (!String.isBlank(secondValue)) {
            return secondValue;
        }

        return fallbackValue;
    }

    private static String compactNormalised(String value) {
        return normalise(value).replaceAll('[^a-z0-9]+', '');
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
