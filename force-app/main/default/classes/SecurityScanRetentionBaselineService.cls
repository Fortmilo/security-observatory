public inherited sharing class SecurityScanRetentionBaselineService {
    private static final Integer MAX_SCANNED_SCANS = 1000;
    private static final Integer MAX_CANDIDATES = 200;

    private static final String BASELINE_TYPE_LATEST = 'Latest Successful';
    private static final String BASELINE_TYPE_DAILY = 'Daily';
    private static final String BASELINE_TYPE_WEEKLY = 'Weekly';
    private static final String BASELINE_TYPE_MONTHLY = 'Monthly';
    private static final String BASELINE_TYPE_MANUAL = 'Manual';

    private static final Integer PRIORITY_NONE = 0;
    private static final Integer PRIORITY_DAILY = 1;
    private static final Integer PRIORITY_WEEKLY = 2;
    private static final Integer PRIORITY_MONTHLY = 3;
    private static final Integer PRIORITY_LATEST = 4;
    private static final Integer PRIORITY_MANUAL = 5;

    private static final Set<String> SUCCESSFUL_SCAN_STATUSES = new Set<String>{
        'Completed',
        'Completed With Warnings'
    };

    public class BaselinePreview {
        @AuraEnabled public Id sourceOrgId;
        @AuraEnabled public Integer scannedCount;
        @AuraEnabled public Integer preservedCount;
        @AuraEnabled public Integer latestCount;
        @AuraEnabled public Integer dailyCount;
        @AuraEnabled public Integer weeklyCount;
        @AuraEnabled public Integer monthlyCount;
        @AuraEnabled public Boolean truncatedInput;
        @AuraEnabled public List<BaselineCandidate> candidates;
    }

    public class BaselineCandidate {
        @AuraEnabled public Id scanId;
        @AuraEnabled public String scanName;
        @AuraEnabled public Datetime scanStartedAt;
        @AuraEnabled public String baselineType;
        @AuraEnabled public String baselineKey;
        @AuraEnabled public String reason;
        @AuraEnabled public Boolean wouldChange;
    }

    private class BaselineSelection {
        Integer priority;
        String baselineType;
        String baselineKey;
        String reason;
        Boolean isManual;
    }

    private class PreviewState {
        BaselinePreview preview;
        List<Security_Scan__c> scans;
        Map<Id, BaselineSelection> selectionsByScanId;
    }

    private class SourceScope {
        Id sourceOrgId;
        String sourceOrgExternalId;
    }

    public static BaselinePreview refreshLocalBaselines() {
        Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
        return refreshBaselines(localSourceOrg == null ? null : localSourceOrg.Id);
    }

    public static BaselinePreview refreshBaselines(Id sourceOrgId) {
        PreviewState state = buildPreviewState(resolveSourceScope(sourceOrgId));
        applyBaselineUpdates(state);
        return state.preview;
    }

    public static BaselinePreview previewBaselines(Id sourceOrgId) {
        return buildPreviewState(resolveSourceScope(sourceOrgId)).preview;
    }

    public static Map<Id, String> getSuggestedPreservationReasonByScanId(Id sourceOrgId) {
        PreviewState state = buildPreviewState(resolveSourceScope(sourceOrgId));
        Map<Id, String> reasonsByScanId = new Map<Id, String>();

        for (Id scanId : state.selectionsByScanId.keySet()) {
            BaselineSelection selection = state.selectionsByScanId.get(scanId);

            if (selection != null && !String.isBlank(selection.reason)) {
                reasonsByScanId.put(scanId, selection.reason);
            }
        }

        return reasonsByScanId;
    }

    private static PreviewState buildPreviewState(SourceScope scope) {
        PreviewState state = new PreviewState();
        state.preview = initialisePreview(scope == null ? null : scope.sourceOrgId);
        state.scans = queryCandidateScans(scope, state.preview);
        state.selectionsByScanId = buildSelections(state.scans);
        populatePreview(state);
        return state;
    }

    private static BaselinePreview initialisePreview(Id sourceOrgId) {
        BaselinePreview preview = new BaselinePreview();
        preview.sourceOrgId = sourceOrgId;
        preview.scannedCount = 0;
        preview.preservedCount = 0;
        preview.latestCount = 0;
        preview.dailyCount = 0;
        preview.weeklyCount = 0;
        preview.monthlyCount = 0;
        preview.truncatedInput = false;
        preview.candidates = new List<BaselineCandidate>();
        return preview;
    }

    private static SourceScope resolveSourceScope(Id sourceOrgId) {
        SourceScope scope = new SourceScope();

        if (sourceOrgId == null) {
            Security_Source_Org__c localSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            if (localSourceOrg != null) {
                scope.sourceOrgId = localSourceOrg.Id;
                scope.sourceOrgExternalId = localSourceOrg.Org_Id__c;
            }
            return scope;
        }

        scope.sourceOrgId = sourceOrgId;
        List<Security_Source_Org__c> sourceOrgs = [
            SELECT Id, Org_Id__c
            FROM Security_Source_Org__c
            WHERE Id = :sourceOrgId
            WITH USER_MODE
            LIMIT 1
        ];

        if (!sourceOrgs.isEmpty()) {
            scope.sourceOrgExternalId = sourceOrgs[0].Org_Id__c;
        }

        return scope;
    }

    private static List<Security_Scan__c> queryCandidateScans(SourceScope scope, BaselinePreview preview) {
        if (scope == null) {
            return new List<Security_Scan__c>();
        }

        List<Security_Scan__c> sourceAwareScans = querySourceAwareSuccessfulScans(scope.sourceOrgId);

        if (!sourceAwareScans.isEmpty()) {
            preview.scannedCount = sourceAwareScans.size();
            preview.truncatedInput = hasAdditionalSourceAwareScans(scope.sourceOrgId, sourceAwareScans);
            return sourceAwareScans;
        }

        if (String.isBlank(scope.sourceOrgExternalId)) {
            return new List<Security_Scan__c>();
        }

        List<Security_Scan__c> legacyScans = queryLegacySuccessfulScans(scope.sourceOrgExternalId);
        preview.scannedCount = legacyScans.size();
        preview.truncatedInput = hasAdditionalLegacyScans(scope.sourceOrgExternalId, legacyScans);
        return legacyScans;
    }

    private static List<Security_Scan__c> querySourceAwareSuccessfulScans(Id sourceOrgId) {
        if (sourceOrgId == null) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT Id, Name, ScanStatus__c, StartedAt__c, CompletedAt__c, CreatedDate,
                   Source_Org__c, SourceOrgId__c,
                   Preserve_From_Retention__c, Retention_Baseline_Type__c,
                   Retention_Baseline_Key__c, Retention_Baseline_At__c,
                   Retention_Baseline_Reason__c
            FROM Security_Scan__c
            WHERE Source_Org__c = :sourceOrgId
            AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY CompletedAt__c DESC, StartedAt__c DESC, CreatedDate DESC, Id DESC
            LIMIT :MAX_SCANNED_SCANS
        ];
    }

    private static List<Security_Scan__c> queryLegacySuccessfulScans(String sourceOrgExternalId) {
        if (String.isBlank(sourceOrgExternalId)) {
            return new List<Security_Scan__c>();
        }

        return [
            SELECT Id, Name, ScanStatus__c, StartedAt__c, CompletedAt__c, CreatedDate,
                   Source_Org__c, SourceOrgId__c,
                   Preserve_From_Retention__c, Retention_Baseline_Type__c,
                   Retention_Baseline_Key__c, Retention_Baseline_At__c,
                   Retention_Baseline_Reason__c
            FROM Security_Scan__c
            WHERE Source_Org__c = null
            AND SourceOrgId__c = :sourceOrgExternalId
            AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            WITH USER_MODE
            ORDER BY CompletedAt__c DESC, StartedAt__c DESC, CreatedDate DESC, Id DESC
            LIMIT :MAX_SCANNED_SCANS
        ];
    }

    private static Boolean hasAdditionalSourceAwareScans(Id sourceOrgId, List<Security_Scan__c> scans) {
        if (sourceOrgId == null || scans.size() < MAX_SCANNED_SCANS) {
            return false;
        }

        Security_Scan__c lastScan = scans[scans.size() - 1];

        if (lastScan.CompletedAt__c == null || lastScan.StartedAt__c == null) {
            return true;
        }

        return ![
            SELECT Id
            FROM Security_Scan__c
            WHERE Source_Org__c = :sourceOrgId
            AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            AND (
                CompletedAt__c < :lastScan.CompletedAt__c
                OR (CompletedAt__c = :lastScan.CompletedAt__c AND StartedAt__c < :lastScan.StartedAt__c)
                OR (CompletedAt__c = :lastScan.CompletedAt__c AND StartedAt__c = :lastScan.StartedAt__c AND CreatedDate < :lastScan.CreatedDate)
                OR (CompletedAt__c = :lastScan.CompletedAt__c AND StartedAt__c = :lastScan.StartedAt__c AND CreatedDate = :lastScan.CreatedDate AND Id < :lastScan.Id)
            )
            WITH USER_MODE
            LIMIT 1
        ].isEmpty();
    }

    private static Boolean hasAdditionalLegacyScans(String sourceOrgExternalId, List<Security_Scan__c> scans) {
        if (String.isBlank(sourceOrgExternalId) || scans.size() < MAX_SCANNED_SCANS) {
            return false;
        }

        Security_Scan__c lastScan = scans[scans.size() - 1];

        if (lastScan.CompletedAt__c == null || lastScan.StartedAt__c == null) {
            return true;
        }

        return ![
            SELECT Id
            FROM Security_Scan__c
            WHERE Source_Org__c = null
            AND SourceOrgId__c = :sourceOrgExternalId
            AND ScanStatus__c IN :SUCCESSFUL_SCAN_STATUSES
            AND (
                CompletedAt__c < :lastScan.CompletedAt__c
                OR (CompletedAt__c = :lastScan.CompletedAt__c AND StartedAt__c < :lastScan.StartedAt__c)
                OR (CompletedAt__c = :lastScan.CompletedAt__c AND StartedAt__c = :lastScan.StartedAt__c AND CreatedDate < :lastScan.CreatedDate)
                OR (CompletedAt__c = :lastScan.CompletedAt__c AND StartedAt__c = :lastScan.StartedAt__c AND CreatedDate = :lastScan.CreatedDate AND Id < :lastScan.Id)
            )
            WITH USER_MODE
            LIMIT 1
        ].isEmpty();
    }

    private static Map<Id, BaselineSelection> buildSelections(List<Security_Scan__c> scans) {
        Map<Id, BaselineSelection> selectionsByScanId = new Map<Id, BaselineSelection>();

        if (scans.isEmpty()) {
            return selectionsByScanId;
        }

        for (Security_Scan__c scan : scans) {
            if (isManualBaseline(scan)) {
                BaselineSelection manualSelection = new BaselineSelection();
                manualSelection.priority = PRIORITY_MANUAL;
                manualSelection.baselineType = BASELINE_TYPE_MANUAL;
                manualSelection.baselineKey = scan.Retention_Baseline_Key__c;
                manualSelection.reason = String.isBlank(scan.Retention_Baseline_Reason__c)
                    ? 'Manual preservation marker already set.'
                    : scan.Retention_Baseline_Reason__c;
                manualSelection.isManual = true;
                selectionsByScanId.put(scan.Id, manualSelection);
            }
        }

        Security_Scan__c latestScan = scans[0];
        applySelection(
            selectionsByScanId,
            latestScan.Id,
            PRIORITY_LATEST,
            BASELINE_TYPE_LATEST,
            'latest',
            'Latest successful scan for this source org.'
        );

        Set<String> seenDays = new Set<String>();
        Set<String> seenWeeks = new Set<String>();
        Set<String> seenMonths = new Set<String>();

        for (Security_Scan__c scan : scans) {
            Date scanDate = getEffectiveScanMoment(scan).dateGmt();
            String dailyKey = formatDayKey(scanDate);
            String weeklyKey = formatWeekKey(scanDate);
            String monthlyKey = formatMonthKey(scanDate);

            if (!seenMonths.contains(monthlyKey)) {
                seenMonths.add(monthlyKey);
                applySelection(
                    selectionsByScanId,
                    scan.Id,
                    PRIORITY_MONTHLY,
                    BASELINE_TYPE_MONTHLY,
                    monthlyKey,
                    'Most recent successful scan for month ' + monthlyKey + '.'
                );
            }

            if (!seenWeeks.contains(weeklyKey)) {
                seenWeeks.add(weeklyKey);
                applySelection(
                    selectionsByScanId,
                    scan.Id,
                    PRIORITY_WEEKLY,
                    BASELINE_TYPE_WEEKLY,
                    weeklyKey,
                    'Most recent successful scan for week ' + weeklyKey + '.'
                );
            }

            if (!seenDays.contains(dailyKey)) {
                seenDays.add(dailyKey);
                applySelection(
                    selectionsByScanId,
                    scan.Id,
                    PRIORITY_DAILY,
                    BASELINE_TYPE_DAILY,
                    dailyKey,
                    'Most recent successful scan for day ' + dailyKey + '.'
                );
            }
        }

        return selectionsByScanId;
    }

    private static void applySelection(
        Map<Id, BaselineSelection> selectionsByScanId,
        Id scanId,
        Integer priority,
        String baselineType,
        String baselineKey,
        String reason
    ) {
        BaselineSelection existingSelection = selectionsByScanId.get(scanId);

        if (existingSelection != null && existingSelection.priority >= priority) {
            return;
        }

        BaselineSelection selection = new BaselineSelection();
        selection.priority = priority;
        selection.baselineType = baselineType;
        selection.baselineKey = baselineKey;
        selection.reason = reason;
        selection.isManual = false;
        selectionsByScanId.put(scanId, selection);
    }

    private static void populatePreview(PreviewState state) {
        for (Security_Scan__c scan : state.scans) {
            BaselineSelection selection = state.selectionsByScanId.get(scan.Id);

            if (selection == null) {
                continue;
            }

            state.preview.preservedCount++;

            if (selection.baselineType == BASELINE_TYPE_LATEST) {
                state.preview.latestCount++;
            } else if (selection.baselineType == BASELINE_TYPE_DAILY) {
                state.preview.dailyCount++;
            } else if (selection.baselineType == BASELINE_TYPE_WEEKLY) {
                state.preview.weeklyCount++;
            } else if (selection.baselineType == BASELINE_TYPE_MONTHLY) {
                state.preview.monthlyCount++;
            }

            if (state.preview.candidates.size() >= MAX_CANDIDATES) {
                continue;
            }

            BaselineCandidate candidate = new BaselineCandidate();
            candidate.scanId = scan.Id;
            candidate.scanName = scan.Name;
            candidate.scanStartedAt = scan.StartedAt__c == null ? getEffectiveScanMoment(scan) : scan.StartedAt__c;
            candidate.baselineType = selection.baselineType;
            candidate.baselineKey = selection.baselineKey;
            candidate.reason = selection.reason;
            candidate.wouldChange = selection.isManual
                ? scan.Preserve_From_Retention__c != true
                : needsAutoBaselineUpdate(scan, selection);
            state.preview.candidates.add(candidate);
        }
    }

    private static void applyBaselineUpdates(PreviewState state) {
        if (state == null || state.scans.isEmpty()) {
            return;
        }

        Datetime baselineCalculatedAt = System.now();
        List<Security_Scan__c> updates = new List<Security_Scan__c>();

        for (Security_Scan__c scan : state.scans) {
            BaselineSelection selection = state.selectionsByScanId.get(scan.Id);

            if (selection == null) {
                if (!shouldClearAutomaticBaseline(scan)) {
                    continue;
                }

                updates.add(new Security_Scan__c(
                    Id = scan.Id,
                    Preserve_From_Retention__c = false,
                    Retention_Baseline_Type__c = null,
                    Retention_Baseline_Key__c = null,
                    Retention_Baseline_At__c = null,
                    Retention_Baseline_Reason__c = null
                ));
                continue;
            }

            if (selection.isManual) {
                if (scan.Preserve_From_Retention__c == true) {
                    continue;
                }

                updates.add(new Security_Scan__c(
                    Id = scan.Id,
                    Preserve_From_Retention__c = true
                ));
                continue;
            }

            if (!needsAutoBaselineUpdate(scan, selection)) {
                continue;
            }

            updates.add(new Security_Scan__c(
                Id = scan.Id,
                Preserve_From_Retention__c = true,
                Retention_Baseline_Type__c = selection.baselineType,
                Retention_Baseline_Key__c = selection.baselineKey,
                Retention_Baseline_At__c = baselineCalculatedAt,
                Retention_Baseline_Reason__c = selection.reason
            ));
        }

        if (!updates.isEmpty()) {
            Database.update(updates, AccessLevel.SYSTEM_MODE);
        }
    }

    private static Boolean needsAutoBaselineUpdate(Security_Scan__c scan, BaselineSelection selection) {
        if (scan == null || selection == null) {
            return false;
        }

        return scan.Preserve_From_Retention__c != true
            || scan.Retention_Baseline_Type__c != selection.baselineType
            || scan.Retention_Baseline_Key__c != selection.baselineKey
            || scan.Retention_Baseline_Reason__c != selection.reason;
    }

    private static Boolean shouldClearAutomaticBaseline(Security_Scan__c scan) {
        if (scan == null || isManualBaseline(scan)) {
            return false;
        }

        return scan.Preserve_From_Retention__c == true
            || !String.isBlank(scan.Retention_Baseline_Type__c)
            || !String.isBlank(scan.Retention_Baseline_Key__c)
            || scan.Retention_Baseline_At__c != null
            || !String.isBlank(scan.Retention_Baseline_Reason__c);
    }

    private static Boolean isManualBaseline(Security_Scan__c scan) {
        return scan != null && scan.Retention_Baseline_Type__c == BASELINE_TYPE_MANUAL;
    }

    private static Datetime getEffectiveScanMoment(Security_Scan__c scan) {
        if (scan.CompletedAt__c != null) {
            return scan.CompletedAt__c;
        }

        if (scan.StartedAt__c != null) {
            return scan.StartedAt__c;
        }

        return scan.CreatedDate;
    }

    private static String formatDayKey(Date value) {
        return String.valueOf(value.year()) + '-' + padTwoDigits(value.month()) + '-' + padTwoDigits(value.day());
    }

    private static String formatMonthKey(Date value) {
        return String.valueOf(value.year()) + '-' + padTwoDigits(value.month());
    }

    private static String formatWeekKey(Date value) {
        Date weekStart = getIsoWeekStart(value);
        Date weekThursday = weekStart.addDays(3);
        Integer isoYear = weekThursday.year();
        Date firstIsoWeekStart = getIsoWeekStart(Date.newInstance(isoYear, 1, 4));
        Integer isoWeekNumber = (firstIsoWeekStart.daysBetween(weekStart) / 7) + 1;
        return String.valueOf(isoYear) + '-W' + padTwoDigits(isoWeekNumber);
    }

    private static Date getIsoWeekStart(Date value) {
        Date mondayAnchor = Date.newInstance(1900, 1, 1);
        Integer dayIndex = Integer.valueOf(
            String.valueOf(Math.mod(mondayAnchor.daysBetween(value), 7))
        );
        return value.addDays(-dayIndex);
    }

    private static String padTwoDigits(Integer value) {
        String stringValue = String.valueOf(value);
        return stringValue.length() < 2 ? '0' + stringValue : stringValue;
    }
}
