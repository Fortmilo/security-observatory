public inherited sharing class SecurityLivePostureService {
    private static final Integer MAX_QUERY_ROWS = 50000;
    private static final String DELEGATED_ADMIN_TOOLING_QUERY_PATH =
        '/services/data/v67.0/tooling/query/?q=';
    private static final Integer MAX_AUDIT_ROWS = 1000;
    private static final Integer MAX_CARD_DETAIL_ROWS = 100;
    private static final Integer LOOKBACK_HOURS = 24;
    private static final Integer STALE_LOGIN_DAYS = 90;
    private static final Integer CERTIFICATE_EXPIRY_WINDOW_DAYS = 1;
    private static final Decimal LOW_AVAILABILITY_COUNT_THRESHOLD = 5;
    private static final Decimal LOW_AVAILABILITY_PERCENT_THRESHOLD = 10;

    private static final String SOURCE_SESSIONS = 'sessions';
    private static final String SOURCE_USER_STATUS = 'userStatus';
    private static final String SOURCE_LOGINS = 'logins';
    private static final String SOURCE_SETUP_AUDIT = 'setupAudit';
    private static final String SOURCE_CERTIFICATES = 'certificates';
    private static final String SOURCE_LICENCES = 'licences';
    private static final String SOURCE_API_ACCESS = 'apiAccess';
    private static final String SOURCE_HIGH_RISK_PERMISSIONS = 'highRiskPermissions';
    private static final String SOURCE_DELEGATED_ADMIN = 'delegatedAdmin';

    @TestVisible
    private static Set<String> forcedUnavailableSources = new Set<String>();
    @TestVisible
    private static List<SessionSnapshot> testSessionSnapshots;
    @TestVisible
    private static Integer testAuthSessionRemainingRowsOverride;
    @TestVisible
    private static List<AuthSession> testAuthSessionRows;
    @TestVisible
    private static Integer testSessionUserRemainingRowsOverride;
    @TestVisible
    private static List<User> testSessionUserRows;
    @TestVisible
    private static List<UserStatusSnapshot> testUserStatusSnapshots;
    @TestVisible
    private static Integer testUserLoginRemainingRowsOverride;
    @TestVisible
    private static List<SObject> testUserLoginRows;
    @TestVisible
    private static Integer testUserStatusUserRemainingRowsOverride;
    @TestVisible
    private static List<User> testUserStatusUserRows;
    @TestVisible
    private static Boolean testUserStatusLockFieldUnavailable;
    @TestVisible
    private static List<LoginSnapshot> testLoginSnapshots;
    @TestVisible
    private static Integer testLoginHistoryRemainingRowsOverride;
    @TestVisible
    private static List<LoginHistory> testLoginHistoryRows;
    @TestVisible
    private static Integer testLoginUserRemainingRowsOverride;
    @TestVisible
    private static List<User> testLoginUserRows;
    @TestVisible
    private static List<AuditSnapshot> testAuditSnapshots;
    @TestVisible
    private static Integer testSetupAuditRemainingRowsOverride;
    @TestVisible
    private static List<SObject> testSetupAuditRows;
    @TestVisible
    private static Integer testSetupAuditSourcePopulationOverride;
    @TestVisible
    private static Boolean testSetupAuditCountFailure;
    @TestVisible
    private static Boolean testSetupAuditDetailQueryAttempted;
    @TestVisible
    private static List<Datetime> testSetupAuditCutoffs = new List<Datetime>();
    @TestVisible
    private static Integer testCreatedByUserRemainingRowsOverride;
    @TestVisible
    private static List<User> testCreatedByUserRows;
    @TestVisible
    private static CertificateScanner.CertificateData testCertificateDataOverride;
    @TestVisible
    private static List<LicenceCapacitySnapshot> testLicenceSnapshots;
    @TestVisible
    private static Integer testUserLicenceRemainingRowsOverride;
    @TestVisible
    private static List<SObject> testUserLicenceRows;
    @TestVisible
    private static Integer testPermissionSetLicenceRemainingRowsOverride;
    @TestVisible
    private static List<SObject> testPermissionSetLicenceRows;
    @TestVisible
    private static Integer testPackageLicenceRemainingRowsOverride;
    @TestVisible
    private static List<SObject> testPackageLicenceRows;
    @TestVisible
    private static Integer testActiveUserRemainingRowsOverride;
    @TestVisible
    private static List<User> testActiveUserRows;
    @TestVisible
    private static List<ApiAccessSnapshot> testApiAccessSnapshots;
    @TestVisible
    private static Integer testApiProfileRemainingRowsOverride;
    @TestVisible
    private static List<Profile> testApiProfileRows;
    @TestVisible
    private static Integer testApiPermissionSetRemainingRowsOverride;
    @TestVisible
    private static List<PermissionSet> testApiPermissionSetRows;
    @TestVisible
    private static Integer testApiPermissionSetAssignmentRemainingRowsOverride;
    @TestVisible
    private static List<PermissionSetAssignment> testApiPermissionSetAssignmentRows;
    @TestVisible
    private static List<HighRiskPermissionSnapshot> testHighRiskPermissionSnapshots;
    @TestVisible
    private static Integer testHighRiskProfileRemainingRowsOverride;
    @TestVisible
    private static List<SObject> testHighRiskProfileRows;
    @TestVisible
    private static Integer testHighRiskPermissionSetRemainingRowsOverride;
    @TestVisible
    private static List<SObject> testHighRiskPermissionSetRows;
    @TestVisible
    private static Boolean testHighRiskPermissionSetFieldsUnavailable;
    @TestVisible
    private static Integer testHighRiskPermissionSetAssignmentRemainingRowsOverride;
    @TestVisible
    private static List<PermissionSetAssignment> testHighRiskPermissionSetAssignmentRows;
    @TestVisible
    private static List<DelegatedAdminMemberSnapshot> testDelegatedAdminMemberSnapshots;
    @TestVisible
    private static Integer testDelegatedAdminUserRemainingRowsOverride;
    @TestVisible
    private static List<User> testDelegatedAdminUserRows;
    @TestVisible
    private static Integer testDelegatedAdminUserLoginRemainingRowsOverride;
    @TestVisible
    private static List<UserLogin> testDelegatedAdminUserLoginRows;
    @TestVisible
    private static Boolean testLockedUserSurfaceAvailableOverride;

    private class LivePostureUnavailableException extends Exception {
    }

    private class ProfileCoverageGap {
        Integer assessedUsers = 0;
        Integer unreadableUsers = 0;
        Map<String, Integer> unreadableByUserType = new Map<String, Integer>();
    }

    @TestVisible
    private with sharing class LivePostureRequestContext {
        private Boolean activeUsersReadAttempted = false;
        private List<User> activeUsers;
        private ProfileCoverageGap apiProfileGap;
        private ProfileCoverageGap highRiskProfileGap;

        @TestVisible
        private List<User> getActiveUsers() {
            if (!activeUsersReadAttempted) {
                activeUsersReadAttempted = true;

                try {
                    Integer remainingRows = getActiveUserRemainingRows();
                    if (remainingRows == 0) {
                        throw new LivePostureUnavailableException(
                            'Active user source is unavailable.'
                        );
                    }
                    Integer payloadLimit = Math.min(
                        MAX_QUERY_ROWS,
                        Math.max(0, remainingRows - 1)
                    );
                    Integer probeLimit = payloadLimit + 1;
                    if (Test.isRunningTest() && testActiveUserRows != null) {
                        activeUsers = new List<User>();
                        for (
                            Integer rowIndex = 0;
                            rowIndex < testActiveUserRows.size() &&
                            rowIndex < probeLimit;
                            rowIndex++
                        ) {
                            activeUsers.add(testActiveUserRows[rowIndex]);
                        }
                    } else {
                        activeUsers = [
                            SELECT
                                Id,
                                Name,
                                Username,
                                ProfileId,
                                Profile.Name,
                                UserType,
                                LastLoginDate
                            FROM User
                            WHERE IsActive = TRUE
                            WITH USER_MODE
                            LIMIT :probeLimit
                        ];
                    }
                    if (activeUsers.size() > payloadLimit) {
                        throw new LivePostureUnavailableException(
                            'Active user source exceeded safe query capacity.'
                        );
                    }
                } catch (Exception ex) {
                    activeUsers = null;
                }
            }

            if (activeUsers == null) {
                throw new LivePostureUnavailableException(
                    'Active user source is unavailable.'
                );
            }

            return activeUsers;
        }
    }

    @TestVisible
    private static Integer getActiveUserRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testActiveUserRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testActiveUserRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    public class LivePostureResponse {
        @AuraEnabled
        public Datetime generatedAt;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public Boolean supportsExport;
        @AuraEnabled
        public List<LivePostureCard> cards;
        @AuraEnabled
        public List<String> warnings;
    }

    public class LivePostureCard {
        @AuraEnabled
        public String key;
        @AuraEnabled
        public String label;
        @AuraEnabled
        public String windowLabel;
        @AuraEnabled
        public Decimal countValue;
        @AuraEnabled
        public String displayValue;
        @AuraEnabled
        public String severity;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public String summary;
        @AuraEnabled
        public String warning;
        @AuraEnabled
        public Boolean isAvailable;
        @AuraEnabled
        public Boolean isClickable;
        @AuraEnabled
        public Boolean supportsDetail;
        @AuraEnabled
        public String detailLabel;
        @AuraEnabled
        public String detailMessage;
        @AuraEnabled
        public List<LivePostureDetailRow> detailRows;
    }

    public class LivePostureDetailRow {
        @AuraEnabled
        public String id;
        @AuraEnabled
        public String title;
        @AuraEnabled
        public String detail;
        @AuraEnabled
        public String status;
        @AuraEnabled
        public String type;
        @AuraEnabled
        public String source;
        @AuraEnabled
        public String observedAt;
        @AuraEnabled
        public String risk;
    }

    public class SessionSnapshot {
        public Id userId;
        public String name;
        public String username;
        public Boolean userActive;
        public String profileName;
        public Boolean isCurrent;
    }

    public class UserStatusSnapshot {
        public Id userId;
        public String name;
        public String username;
        public Boolean isFrozen;
        public Boolean isLocked;
        public Boolean lockFieldAvailable;
    }

    public class LoginSnapshot {
        public Id userId;
        public String username;
        public Datetime loginTime;
        public String loginType;
        public String application;
        public String status;
    }

    public class AuditSnapshot {
        public Datetime createdDate;
        public String action;
        public String displayText;
        public String section;
        public String createdByName;
        public String createdByUsername;
    }

    public class LicenceCapacitySnapshot {
        public String sourceType;
        public String licenceName;
        public Decimal totalLicences;
        public Decimal usedLicences;
        public Date expiryDate;
    }

    public class ApiAccessSnapshot {
        public Id userId;
        public String name;
        public String username;
        public String profileName;
        public String userType;
        public Datetime lastLoginDate;
        public Boolean profileApiEnabled;
        public List<String> permissionSetNames = new List<String>();
    }

    public class HighRiskPermissionSnapshot {
        public Id userId;
        public String name;
        public String username;
        public Set<String> permissionLabels = new Set<String>();
    }

    public class DelegatedAdminMemberSnapshot {
        public Id userId;
        public String name;
        public String username;
        public Boolean isActive;
        public Boolean isFrozen;
    }

    private class SessionSummary {
        Integer activeSessions = 0;
        Integer adminSessions = 0;
        Integer inactiveUsersWithCurrentSessions = 0;
    }

    private class AuditSummary {
        Integer sensitiveChanges = 0;
        Integer securityCriticalChanges = 0;
    }

    private class AuditAcquisition {
        List<AuditSnapshot> snapshots = new List<AuditSnapshot>();
        Integer sourcePopulation;
        Integer returnedPopulation = 0;
        Integer evaluatedPopulation = 0;
        Boolean knownPopulationExceedsReturned = false;
        Boolean probeRowProvesMore = false;
        Boolean isComplete = true;
    }

    private class LicencePressureSummary {
        Integer pressuredPools = 0;
        Integer highPressurePools = 0;
        Integer mediumPressurePools = 0;
        Integer visiblePoolCount = 0;
        Integer unavailableSourceCount = 0;
    }

    private class ApiAccessSummary {
        Integer apiEnabledUsers = 0;
        Integer adminUsers = 0;
        Integer nonIntegrationUsers = 0;
        Integer staleNonIntegrationUsers = 0;
    }

    public static LivePostureResponse getLivePosture() {
        LivePostureResponse response = new LivePostureResponse();
        LivePostureRequestContext requestContext = new LivePostureRequestContext();
        response.generatedAt = System.now();
        response.supportsExport = true;
        response.cards = new List<LivePostureCard>();
        response.warnings = new List<String>();

        addSessionCards(response);
        addUserStatusCards(response);
        addLoginCard(response);
        addSetupAuditCard(response);
        addCertificateCards(response);
        addLicencePressureCard(response);
        addApiAccessCard(response, requestContext);
        addHighRiskPermissionCard(response, requestContext);
        addDelegatedAdminCard(response);

        Integer availableCardCount = 0;
        Integer unavailableCardCount = 0;

        for (LivePostureCard card : response.cards) {
            if (card.key == 'live.identity.delegated_admin_active_now') {
                continue;
            }
            if (card.isAvailable == true) {
                availableCardCount++;
            } else {
                unavailableCardCount++;
            }
        }

        if (availableCardCount == 0) {
            response.status = 'Unavailable';
        } else if (unavailableCardCount > 0) {
            response.status = 'Partial';
        } else {
            response.status = 'Ready';
        }

        return response;
    }

    @TestVisible
    private static void resetTestOverrides() {
        forcedUnavailableSources = new Set<String>();
        testSessionSnapshots = null;
        testAuthSessionRemainingRowsOverride = null;
        testAuthSessionRows = null;
        testSessionUserRemainingRowsOverride = null;
        testSessionUserRows = null;
        testUserStatusSnapshots = null;
        testUserLoginRemainingRowsOverride = null;
        testUserLoginRows = null;
        testUserStatusUserRemainingRowsOverride = null;
        testUserStatusUserRows = null;
        testUserStatusLockFieldUnavailable = null;
        testLoginSnapshots = null;
        testLoginHistoryRemainingRowsOverride = null;
        testLoginHistoryRows = null;
        testLoginUserRemainingRowsOverride = null;
        testLoginUserRows = null;
        testAuditSnapshots = null;
        testSetupAuditRemainingRowsOverride = null;
        testSetupAuditRows = null;
        testSetupAuditSourcePopulationOverride = null;
        testSetupAuditCountFailure = null;
        testSetupAuditDetailQueryAttempted = false;
        testSetupAuditCutoffs = new List<Datetime>();
        testCreatedByUserRemainingRowsOverride = null;
        testCreatedByUserRows = null;
        testCertificateDataOverride = null;
        testLicenceSnapshots = null;
        testUserLicenceRemainingRowsOverride = null;
        testUserLicenceRows = null;
        testPermissionSetLicenceRemainingRowsOverride = null;
        testPermissionSetLicenceRows = null;
        testPackageLicenceRemainingRowsOverride = null;
        testPackageLicenceRows = null;
        testActiveUserRemainingRowsOverride = null;
        testActiveUserRows = null;
        testApiAccessSnapshots = null;
        testApiProfileRemainingRowsOverride = null;
        testApiProfileRows = null;
        testApiPermissionSetRemainingRowsOverride = null;
        testApiPermissionSetRows = null;
        testApiPermissionSetAssignmentRemainingRowsOverride = null;
        testApiPermissionSetAssignmentRows = null;
        testHighRiskPermissionSnapshots = null;
        testHighRiskProfileRemainingRowsOverride = null;
        testHighRiskProfileRows = null;
        testHighRiskPermissionSetRemainingRowsOverride = null;
        testHighRiskPermissionSetRows = null;
        testHighRiskPermissionSetFieldsUnavailable = null;
        testHighRiskPermissionSetAssignmentRemainingRowsOverride = null;
        testHighRiskPermissionSetAssignmentRows = null;
        testDelegatedAdminMemberSnapshots = null;
        testDelegatedAdminUserRemainingRowsOverride = null;
        testDelegatedAdminUserRows = null;
        testDelegatedAdminUserLoginRemainingRowsOverride = null;
        testDelegatedAdminUserLoginRows = null;
        testLockedUserSurfaceAvailableOverride = null;
    }

    private static void addSessionCards(LivePostureResponse response) {
        try {
            List<SessionSnapshot> snapshots = getSessionSnapshots();
            SessionSummary summary = summariseSessions(snapshots);

            LivePostureCard activeCard = buildCountCard(
                'live.sessions.active_now',
                'Active Sessions Now',
                'Current',
                summary.activeSessions,
                summary.activeSessions > 0 ? 'Info' : 'None',
                summary.activeSessions > 0
                    ? 'Current interactive sessions are visible in the live security posture panel.'
                    : 'No current interactive sessions were visible in the live security posture panel.'
            );
            attachDetailSupport(
                activeCard,
                summary.activeSessions,
                'Current session rows',
                buildSessionDetailRows(snapshots, false, false),
                null
            );
            response.cards.add(activeCard);

            LivePostureCard adminCard = buildCountCard(
                'live.sessions.admin_now',
                'Admin Sessions Now',
                'Current',
                summary.adminSessions,
                summary.adminSessions > 0 ? 'Medium' : 'None',
                summary.adminSessions > 0
                    ? 'Current System Administrator sessions are visible right now.'
                    : 'No current System Administrator sessions were visible right now.'
            );
            attachDetailSupport(
                adminCard,
                summary.adminSessions,
                'Current administrator sessions',
                buildSessionDetailRows(snapshots, true, false),
                null
            );
            response.cards.add(adminCard);

            LivePostureCard inactiveCard = buildCountCard(
                'live.sessions.inactive_user_now',
                'Inactive Users With Active Sessions',
                'Current',
                summary.inactiveUsersWithCurrentSessions,
                summary.inactiveUsersWithCurrentSessions > 0
                    ? 'Critical'
                    : 'None',
                summary.inactiveUsersWithCurrentSessions > 0
                    ? 'Inactive users still have current sessions. Raw session identifiers and IP addresses are not exposed here.'
                    : 'No inactive users with current sessions were visible right now.'
            );
            attachDetailSupport(
                inactiveCard,
                summary.inactiveUsersWithCurrentSessions,
                'Inactive users with current sessions',
                buildSessionDetailRows(snapshots, false, true),
                null
            );
            response.cards.add(inactiveCard);
        } catch (Exception ex) {
            addUnavailableCards(
                response,
                new List<String>{
                    'live.sessions.active_now',
                    'live.sessions.admin_now',
                    'live.sessions.inactive_user_now'
                },
                new List<String>{
                    'Active Sessions Now',
                    'Admin Sessions Now',
                    'Inactive Users With Active Sessions'
                },
                'Current',
                'Live session posture is temporarily unavailable.'
            );
        }
    }

    private static void addUserStatusCards(LivePostureResponse response) {
        try {
            List<UserStatusSnapshot> snapshots = getUserStatusSnapshots();
            Set<Id> frozenUserIds = new Set<Id>();
            Set<Id> lockedUserIds = new Set<Id>();
            Boolean lockFieldAvailable = false;

            for (UserStatusSnapshot snapshot : snapshots) {
                if (snapshot == null || snapshot.userId == null) {
                    continue;
                }

                if (snapshot.isFrozen == true) {
                    frozenUserIds.add(snapshot.userId);
                }

                if (snapshot.lockFieldAvailable == true) {
                    lockFieldAvailable = true;
                }

                if (snapshot.isLocked == true) {
                    lockedUserIds.add(snapshot.userId);
                }
            }

            if (
                Test.isRunningTest() &&
                testLockedUserSurfaceAvailableOverride != null
            ) {
                lockFieldAvailable = testLockedUserSurfaceAvailableOverride;
            }

            LivePostureCard frozenCard = buildCountCard(
                'live.users.frozen_now',
                'Frozen Users Now',
                'Current',
                frozenUserIds.size(),
                frozenUserIds.isEmpty() ? 'None' : 'Info',
                frozenUserIds.isEmpty()
                    ? 'No frozen users were visible right now.'
                    : 'Frozen users are visible right now. This panel does not expose usernames or raw login state.'
            );
            attachDetailSupport(
                frozenCard,
                frozenUserIds.size(),
                'Frozen user rows',
                buildUserStatusDetailRows(snapshots, true),
                null
            );
            response.cards.add(frozenCard);

            if (lockFieldAvailable) {
                LivePostureCard lockedCard = buildCountCard(
                    'live.users.locked_now',
                    'Locked Users Now',
                    'Current',
                    lockedUserIds.size(),
                    lockedUserIds.isEmpty() ? 'None' : 'Info',
                    lockedUserIds.isEmpty()
                        ? 'No locked users were visible right now.'
                        : 'Locked users are visible right now through the safe UserLogin surface.'
                );
                attachDetailSupport(
                    lockedCard,
                    lockedUserIds.size(),
                    'Locked user rows',
                    buildUserStatusDetailRows(snapshots, false),
                    null
                );
                response.cards.add(lockedCard);
            } else {
                addWarning(
                    response,
                    'Locked user posture is not safely exposed in this Salesforce API surface.'
                );
                response.cards.add(
                    buildUnavailableCard(
                        'live.users.locked_now',
                        'Locked Users Now',
                        'Current',
                        'Locked user posture is not safely exposed in this Salesforce API surface.'
                    )
                );
            }
        } catch (Exception ex) {
            response.cards.add(
                buildUnavailableCard(
                    'live.users.frozen_now',
                    'Frozen Users Now',
                    'Current',
                    'Live user status posture is temporarily unavailable.'
                )
            );
            response.cards.add(
                buildUnavailableCard(
                    'live.users.locked_now',
                    'Locked Users Now',
                    'Current',
                    'Live user status posture is temporarily unavailable.'
                )
            );
            addWarning(
                response,
                'Live user status posture is temporarily unavailable.'
            );
        }
    }

    private static void addLoginCard(LivePostureResponse response) {
        try {
            List<LoginSnapshot> snapshots = getLoginSnapshots();
            Integer failedCount = 0;

            for (LoginSnapshot snapshot : snapshots) {
                if (snapshot == null || isSuccessfulLogin(snapshot.status)) {
                    continue;
                }

                if (
                    snapshot.loginTime != null &&
                    snapshot.loginTime >= getLookbackCutoff()
                ) {
                    failedCount++;
                }
            }

            LivePostureCard failedLoginCard = buildCountCard(
                'live.logins.failed_24h',
                'Failed Logins',
                'Last 24 Hours',
                failedCount,
                failedCount > 0 ? 'Medium' : 'None',
                failedCount > 0
                    ? 'Failed login attempts were observed in the last 24 hours. Raw IP addresses are not exposed here.'
                    : 'No failed login attempts were observed in the last 24 hours.'
            );
            attachDetailSupport(
                failedLoginCard,
                failedCount,
                'Failed login rows',
                buildFailedLoginDetailRows(snapshots),
                null
            );
            response.cards.add(failedLoginCard);
        } catch (Exception ex) {
            response.cards.add(
                buildUnavailableCard(
                    'live.logins.failed_24h',
                    'Failed Logins',
                    'Last 24 Hours',
                    'Live login posture is temporarily unavailable.'
                )
            );
            addWarning(
                response,
                'Live login posture is temporarily unavailable.'
            );
        }
    }

    private static void addSetupAuditCard(LivePostureResponse response) {
        try {
            Datetime cutoff = getLookbackCutoff();
            AuditAcquisition acquisition = getAuditAcquisition(cutoff);
            AuditSummary summary = summariseAudit(
                acquisition.snapshots,
                cutoff
            );
            String severity = summary.securityCriticalChanges > 0
                ? 'High'
                : (summary.sensitiveChanges > 0 ? 'Medium' : 'None');

            LivePostureCard auditCard = buildCountCard(
                'live.setup.sensitive_changes_24h',
                'Sensitive Setup Changes',
                'Last 24 Hours',
                summary.sensitiveChanges,
                severity,
                summary.sensitiveChanges > 0
                    ? 'Recent security-sensitive Setup activity was observed. Raw sensitive Setup values are not exposed here.'
                    : 'No sensitive Setup changes were observed in the last 24 hours.'
            );
            attachDetailSupport(
                auditCard,
                summary.sensitiveChanges,
                'Sensitive Setup change rows',
                buildAuditDetailRows(acquisition.snapshots, cutoff),
                null
            );
            if (!acquisition.isComplete) {
                auditCard.status = 'Ready';
                auditCard.isAvailable = true;
                if (summary.sensitiveChanges > 0) {
                    auditCard.countValue = Decimal.valueOf(
                        String.valueOf(summary.sensitiveChanges)
                    );
                    auditCard.displayValue = String.valueOf(
                        summary.sensitiveChanges
                    ) + '+';
                    auditCard.severity = summary.securityCriticalChanges > 0
                        ? 'High'
                        : 'Medium';
                    auditCard.isClickable = true;
                    auditCard.supportsDetail = true;
                    auditCard.warning = buildAuditBoundedWarning(
                        acquisition,
                        false
                    );
                    auditCard.detailMessage = combineMessages(
                        auditCard.warning,
                        auditCard.detailMessage
                    );
                } else {
                    auditCard.countValue = 0;
                    auditCard.displayValue = '0+';
                    auditCard.severity = 'Info';
                    auditCard.isClickable = false;
                    auditCard.supportsDetail = false;
                    auditCard.warning = buildAuditBoundedWarning(
                        acquisition,
                        true
                    );
                    auditCard.summary = auditCard.warning;
                    auditCard.detailMessage = auditCard.warning;
                }
                addWarning(response, auditCard.warning);
            }
            response.cards.add(auditCard);
        } catch (Exception ex) {
            response.cards.add(
                buildUnavailableCard(
                    'live.setup.sensitive_changes_24h',
                    'Sensitive Setup Changes',
                    'Last 24 Hours',
                    'Live Setup Audit Trail posture is temporarily unavailable.'
                )
            );
            addWarning(
                response,
                'Live Setup Audit Trail posture is temporarily unavailable.'
            );
        }
    }

    private static String buildAuditBoundedWarning(
        AuditAcquisition acquisition,
        Boolean zeroSensitiveObserved
    ) {
        String populationDescription;
        if (
            acquisition.sourcePopulation != null &&
            acquisition.sourcePopulation >= acquisition.returnedPopulation
        ) {
            populationDescription = String.valueOf(
                acquisition.evaluatedPopulation
            ) +
                ' of ' +
                String.valueOf(acquisition.sourcePopulation) +
                ' Setup Audit Trail entries in the last 24 hours were evaluated';
        } else if (
            acquisition.sourcePopulation != null &&
            acquisition.sourcePopulation < acquisition.returnedPopulation
        ) {
            populationDescription = String.valueOf(
                acquisition.evaluatedPopulation
            ) +
                ' Setup Audit Trail entries in the last 24 hours were evaluated; ' +
                'COUNT reported ' +
                String.valueOf(acquisition.sourcePopulation) +
                ' entries before the detail read';
        } else if (acquisition.probeRowProvesMore) {
            populationDescription = 'the ' +
                String.valueOf(acquisition.evaluatedPopulation) +
                ' most recent Setup Audit Trail entries in the last 24 hours were evaluated and more entries exist. The total was not determined';
        } else {
            populationDescription = String.valueOf(
                acquisition.evaluatedPopulation
            ) +
                ' Setup Audit Trail entries in the last 24 hours were evaluated, ' +
                'but available query-row headroom was filled before completeness ' +
                'could be proven. The total was not determined';
        }

        if (zeroSensitiveObserved) {
            return 'Bounded evidence: zero sensitive Setup changes were observed only in the evaluated evidence. ' +
                populationDescription +
                '. The full population was not evaluated, so absence is not established.';
        }
        return 'Bounded evidence: ' +
            populationDescription +
            ', so this count is a lower bound and may be understated.';
    }

    private static void addCertificateCards(LivePostureResponse response) {
        try {
            CertificateScanner.CertificateData data = getCertificateData();

            if (data == null || data.hadError == true) {
                addWarning(
                    response,
                    'Live certificate posture is temporarily unavailable.'
                );
                response.cards.add(
                    buildUnavailableCard(
                        'live.certificates.expiring_24h',
                        'Certificates Expiring Next 24 Hours',
                        'Next 24 Hours',
                        'Live certificate posture is temporarily unavailable.'
                    )
                );
                response.cards.add(
                    buildUnavailableCard(
                        'live.certificates.expired_today',
                        'Certificates Expired As Of Today',
                        'Today',
                        'Live certificate posture is temporarily unavailable.'
                    )
                );
                return;
            }

            Integer expiringSoonCount = 0;
            Integer expiredAsOfTodayCount = 0;

            for (
                CertificateScanner.CertificateRecord certificateRecord : data.certificates
            ) {
                if (
                    certificateRecord == null ||
                    certificateRecord.expirationDate == null
                ) {
                    continue;
                }

                Integer daysUntilExpiry = Date.today()
                    .daysBetween(certificateRecord.expirationDate);

                if (
                    daysUntilExpiry >= 0 &&
                    daysUntilExpiry <= CERTIFICATE_EXPIRY_WINDOW_DAYS
                ) {
                    expiringSoonCount++;
                }

                if (daysUntilExpiry < 0) {
                    expiredAsOfTodayCount++;
                }
            }

            LivePostureCard expiringCard = buildCountCard(
                'live.certificates.expiring_24h',
                'Certificates Expiring Next 24 Hours',
                'Next 24 Hours',
                expiringSoonCount,
                expiringSoonCount > 0 ? 'High' : 'None',
                expiringSoonCount > 0
                    ? 'Certificates are nearing expiry. Certificate material is never exposed here.'
                    : 'No certificates were expiring within the next day.'
            );
            expiringCard.warning = 'Certificate expiry is day-based in the current Tooling API surface and is rounded to today/tomorrow.';
            attachDetailSupport(
                expiringCard,
                expiringSoonCount,
                'Expiring certificate rows',
                buildCertificateDetailRows(data.certificates, false),
                expiringCard.warning
            );
            response.cards.add(expiringCard);
            addWarning(response, expiringCard.warning);

            LivePostureCard expiredCard = buildCountCard(
                'live.certificates.expired_today',
                'Certificates Expired As Of Today',
                'Today',
                expiredAsOfTodayCount,
                expiredAsOfTodayCount > 0 ? 'High' : 'None',
                expiredAsOfTodayCount > 0
                    ? 'Expired certificates are visible as of today. Certificate bodies and private keys are never exposed here.'
                    : 'No certificates were expired as of today.'
            );
            attachDetailSupport(
                expiredCard,
                expiredAsOfTodayCount,
                'Expired certificate rows',
                buildCertificateDetailRows(data.certificates, true),
                null
            );
            response.cards.add(expiredCard);
        } catch (Exception ex) {
            response.cards.add(
                buildUnavailableCard(
                    'live.certificates.expiring_24h',
                    'Certificates Expiring Next 24 Hours',
                    'Next 24 Hours',
                    'Live certificate posture is temporarily unavailable.'
                )
            );
            response.cards.add(
                buildUnavailableCard(
                    'live.certificates.expired_today',
                    'Certificates Expired As Of Today',
                    'Today',
                    'Live certificate posture is temporarily unavailable.'
                )
            );
            addWarning(
                response,
                'Live certificate posture is temporarily unavailable.'
            );
        }
    }

    private static void addLicencePressureCard(LivePostureResponse response) {
        try {
            List<LicenceCapacitySnapshot> snapshots = getLicenceCapacitySnapshots();
            LicencePressureSummary summary = summariseLicencePressure(
                snapshots
            );
            LivePostureCard card = buildCountCard(
                'live.licences.pressure_now',
                'Immediate Licence Pressure',
                'Current',
                summary.pressuredPools,
                summary.highPressurePools > 0
                    ? 'High'
                    : (summary.mediumPressurePools > 0 ? 'Medium' : 'None'),
                summary.pressuredPools > 0
                    ? 'Licence pools are low, exhausted or over-assigned right now.'
                    : 'No immediate low-availability licence pressure was visible right now.'
            );

            if (summary.unavailableSourceCount > 0) {
                card.warning = 'Some licence sources were not safely available and were excluded from this live summary.';
                addWarning(response, card.warning);
            }

            attachDetailSupport(
                card,
                summary.pressuredPools,
                'Licence pressure rows',
                buildLicencePressureDetailRows(snapshots),
                card.warning
            );
            response.cards.add(card);
        } catch (Exception ex) {
            response.cards.add(
                buildUnavailableCard(
                    'live.licences.pressure_now',
                    'Immediate Licence Pressure',
                    'Current',
                    'Live licence pressure is temporarily unavailable.'
                )
            );
            addWarning(
                response,
                'Live licence pressure is temporarily unavailable.'
            );
        }
    }

    private static void addApiAccessCard(
        LivePostureResponse response,
        LivePostureRequestContext requestContext
    ) {
        try {
            List<ApiAccessSnapshot> snapshots = getApiAccessSnapshots(
                requestContext
            );
            ApiAccessSummary summary = summariseApiAccess(snapshots);
            String severity = summary.adminUsers > 0 ||
                summary.staleNonIntegrationUsers > 0
                ? 'High'
                : (summary.nonIntegrationUsers > 0
                      ? 'Medium'
                      : (summary.apiEnabledUsers > 0 ? 'Info' : 'None'));
            String coverageWarning = buildProfileCoverageWarning(
                requestContext.apiProfileGap,
                'API access'
            );
            if (severity == 'None' && coverageWarning != null) {
                severity = 'Info';
            }

            LivePostureCard apiCard = buildCountCard(
                'live.api.api_enabled_users_now',
                'API-Enabled Active Users',
                'Current',
                summary.apiEnabledUsers,
                severity,
                summary.apiEnabledUsers > 0
                    ? 'Active users currently have API access. Integration-only naming, stale-login posture and admin access were considered in the risk summary.'
                    : (coverageWarning == null
                          ? 'No active users with API access were visible right now.'
                          : 'No active users with API access were found among users whose Profile settings could be read.')
            );
            apiCard.warning = coverageWarning;
            addWarning(response, coverageWarning);
            attachDetailSupport(
                apiCard,
                summary.apiEnabledUsers,
                'API-enabled user rows',
                buildApiAccessDetailRows(snapshots),
                coverageWarning
            );
            response.cards.add(apiCard);
        } catch (Exception ex) {
            response.cards.add(
                buildUnavailableCard(
                    'live.api.api_enabled_users_now',
                    'API-Enabled Active Users',
                    'Current',
                    'Live API access posture is temporarily unavailable.'
                )
            );
            addWarning(
                response,
                'Live API access posture is temporarily unavailable.'
            );
        }
    }

    private static void addHighRiskPermissionCard(
        LivePostureResponse response,
        LivePostureRequestContext requestContext
    ) {
        try {
            List<HighRiskPermissionSnapshot> snapshots = getHighRiskPermissionSnapshots(
                requestContext
            );
            Set<Id> impactedUsers = new Set<Id>();

            for (HighRiskPermissionSnapshot snapshot : snapshots) {
                if (
                    snapshot == null ||
                    snapshot.userId == null ||
                    snapshot.permissionLabels == null ||
                    snapshot.permissionLabels.isEmpty()
                ) {
                    continue;
                }

                impactedUsers.add(snapshot.userId);
            }
            String coverageWarning = buildProfileCoverageWarning(
                requestContext.highRiskProfileGap,
                'high-risk permissions'
            );

            LivePostureCard permissionCard = buildCountCard(
                'live.identity.high_risk_permission_users_now',
                'High-Risk Permission Users',
                'Current',
                impactedUsers.size(),
                impactedUsers.isEmpty()
                    ? (coverageWarning == null ? 'None' : 'Info')
                    : 'High',
                impactedUsers.isEmpty()
                    ? (coverageWarning == null
                          ? 'No active users with currently visible high-risk permission grants were found.'
                          : 'No active users with high-risk permission grants were found among users whose Profile settings could be read.')
                    : 'Active users currently hold one or more high-risk permissions such as broad data, user management or access review permissions.'
            );
            permissionCard.warning = coverageWarning;
            addWarning(response, coverageWarning);
            attachDetailSupport(
                permissionCard,
                impactedUsers.size(),
                'High-risk permission user rows',
                buildHighRiskPermissionDetailRows(snapshots),
                coverageWarning
            );
            response.cards.add(permissionCard);
        } catch (Exception ex) {
            response.cards.add(
                buildUnavailableCard(
                    'live.identity.high_risk_permission_users_now',
                    'High-Risk Permission Users',
                    'Current',
                    'Live high-risk permission posture is temporarily unavailable.'
                )
            );
            addWarning(
                response,
                'Live high-risk permission posture is temporarily unavailable.'
            );
        }
    }

    private static void addDelegatedAdminCard(LivePostureResponse response) {
        try {
            List<DelegatedAdminMemberSnapshot> snapshots = getDelegatedAdminMemberSnapshots();
            Integer activeMemberCount = 0;

            for (DelegatedAdminMemberSnapshot snapshot : snapshots) {
                if (
                    snapshot != null &&
                    snapshot.isActive == true &&
                    snapshot.isFrozen != true
                ) {
                    activeMemberCount++;
                }
            }

            LivePostureCard delegatedAdminCard = buildCountCard(
                'live.identity.delegated_admin_active_now',
                'Delegated Admin Access',
                'Current',
                activeMemberCount,
                activeMemberCount > 0 ? 'Medium' : 'None',
                activeMemberCount > 0
                    ? 'Active delegated administration members are visible right now.'
                    : 'No active delegated administration members were visible right now.'
            );
            attachDetailSupport(
                delegatedAdminCard,
                activeMemberCount,
                'Delegated admin rows',
                buildDelegatedAdminDetailRows(snapshots),
                null
            );
            response.cards.add(delegatedAdminCard);
        } catch (Exception ex) {
            String warning = 'Live delegated admin posture is temporarily unavailable.';
            response.cards.add(
                buildUnavailableCard(
                    'live.identity.delegated_admin_active_now',
                    'Delegated Admin Access',
                    'Current',
                    warning
                )
            );
            // The card remains visible, while the yellow unavailable-check summary omits it.
        }
    }

    private static SessionSummary summariseSessions(
        List<SessionSnapshot> snapshots
    ) {
        SessionSummary summary = new SessionSummary();
        Set<Id> inactiveUserIds = new Set<Id>();

        for (SessionSnapshot snapshot : snapshots) {
            if (snapshot == null || snapshot.isCurrent == false) {
                continue;
            }

            summary.activeSessions++;

            if (normalise(snapshot.profileName) == 'system administrator') {
                summary.adminSessions++;
            }

            if (snapshot.userActive == false && snapshot.userId != null) {
                inactiveUserIds.add(snapshot.userId);
            }
        }

        summary.inactiveUsersWithCurrentSessions = inactiveUserIds.size();
        return summary;
    }

    private static AuditSummary summariseAudit(
        List<AuditSnapshot> snapshots,
        Datetime cutoff
    ) {
        AuditSummary summary = new AuditSummary();
        recordSetupAuditCutoffForTest(cutoff);

        for (AuditSnapshot snapshot : snapshots) {
            if (
                snapshot == null ||
                snapshot.createdDate == null ||
                snapshot.createdDate < cutoff
            ) {
                continue;
            }

            if (isSensitiveAuditChange(snapshot)) {
                summary.sensitiveChanges++;
            }

            if (isSecurityCriticalAuditChange(snapshot)) {
                summary.securityCriticalChanges++;
            }
        }

        return summary;
    }

    private static LicencePressureSummary summariseLicencePressure(
        List<LicenceCapacitySnapshot> snapshots
    ) {
        LicencePressureSummary summary = new LicencePressureSummary();

        for (LicenceCapacitySnapshot snapshot : snapshots) {
            if (snapshot == null) {
                summary.unavailableSourceCount++;
                continue;
            }

            summary.visiblePoolCount++;
            String severity = getAvailabilitySeverity(snapshot);

            if (severity == 'High') {
                summary.pressuredPools++;
                summary.highPressurePools++;
            } else if (severity == 'Medium') {
                summary.pressuredPools++;
                summary.mediumPressurePools++;
            }
        }

        return summary;
    }

    private static ApiAccessSummary summariseApiAccess(
        List<ApiAccessSnapshot> snapshots
    ) {
        ApiAccessSummary summary = new ApiAccessSummary();

        for (ApiAccessSnapshot snapshot : snapshots) {
            if (snapshot == null) {
                continue;
            }

            summary.apiEnabledUsers++;

            if (normalise(snapshot.profileName) == 'system administrator') {
                summary.adminUsers++;
            }

            if (!isExpectedIntegrationUser(snapshot)) {
                summary.nonIntegrationUsers++;

                if (isStaleLogin(snapshot.lastLoginDate)) {
                    summary.staleNonIntegrationUsers++;
                }
            }
        }

        return summary;
    }

    private static List<LivePostureDetailRow> buildSessionDetailRows(
        List<SessionSnapshot> snapshots,
        Boolean adminsOnly,
        Boolean inactiveUsersOnly
    ) {
        List<LivePostureDetailRow> rows = new List<LivePostureDetailRow>();
        Map<Id, LivePostureDetailRow> uniqueInactiveRowsByUserId = new Map<Id, LivePostureDetailRow>();

        for (SessionSnapshot snapshot : snapshots) {
            if (snapshot == null || snapshot.isCurrent == false) {
                continue;
            }

            Boolean isAdmin =
                normalise(snapshot.profileName) == 'system administrator';
            Boolean isInactiveUser = snapshot.userActive == false;

            if (adminsOnly && !isAdmin) {
                continue;
            }

            if (inactiveUsersOnly && !isInactiveUser) {
                continue;
            }

            LivePostureDetailRow row = buildDetailRow(
                'session:' +
                    String.valueOf(snapshot.userId) +
                    ':' +
                    rows.size(),
                buildUserTitle(snapshot.name, snapshot.username),
                firstNonBlank(
                    snapshot.username,
                    snapshot.profileName,
                    'Current session'
                ),
                isInactiveUser ? 'Inactive user' : 'Active user',
                isAdmin ? 'Administrator session' : 'Current session',
                'AuthSession',
                '',
                isInactiveUser ? 'Critical' : (isAdmin ? 'Medium' : 'Info')
            );

            if (inactiveUsersOnly && snapshot.userId != null) {
                uniqueInactiveRowsByUserId.put(snapshot.userId, row);
                continue;
            }

            rows.add(row);
        }

        if (inactiveUsersOnly) {
            rows.addAll(uniqueInactiveRowsByUserId.values());
        }

        return rows;
    }

    private static List<LivePostureDetailRow> buildUserStatusDetailRows(
        List<UserStatusSnapshot> snapshots,
        Boolean frozenOnly
    ) {
        Map<Id, LivePostureDetailRow> rowsByUserId = new Map<Id, LivePostureDetailRow>();

        for (UserStatusSnapshot snapshot : snapshots) {
            if (snapshot == null || snapshot.userId == null) {
                continue;
            }

            Boolean includeRow = frozenOnly
                ? snapshot.isFrozen == true
                : snapshot.isLocked == true;

            if (!includeRow) {
                continue;
            }

            rowsByUserId.put(
                snapshot.userId,
                buildDetailRow(
                    'user-status:' +
                        String.valueOf(snapshot.userId) +
                        ':' +
                        (frozenOnly ? 'frozen' : 'locked'),
                    buildUserTitle(snapshot.name, snapshot.username),
                    firstNonBlank(
                        snapshot.username,
                        null,
                        frozenOnly ? 'Frozen user' : 'Locked user'
                    ),
                    frozenOnly ? 'Frozen' : 'Locked',
                    'User status',
                    'UserLogin',
                    '',
                    'Info'
                )
            );
        }

        return new List<LivePostureDetailRow>(rowsByUserId.values());
    }

    private static List<LivePostureDetailRow> buildFailedLoginDetailRows(
        List<LoginSnapshot> snapshots
    ) {
        List<LivePostureDetailRow> rows = new List<LivePostureDetailRow>();
        Datetime cutoff = getLookbackCutoff();

        for (LoginSnapshot snapshot : snapshots) {
            if (snapshot == null || isSuccessfulLogin(snapshot.status)) {
                continue;
            }

            if (snapshot.loginTime == null || snapshot.loginTime < cutoff) {
                continue;
            }

            rows.add(
                buildDetailRow(
                    'failed-login:' +
                        String.valueOf(snapshot.userId) +
                        ':' +
                        rows.size(),
                    firstNonBlank(snapshot.username, null, 'Failed login'),
                    firstNonBlank(
                        snapshot.loginType,
                        snapshot.application,
                        'Authentication attempt'
                    ),
                    firstNonBlank(snapshot.status, null, 'Failed'),
                    'Failed login',
                    'LoginHistory',
                    formatDatetimeValue(snapshot.loginTime),
                    'Medium'
                )
            );
        }

        return rows;
    }

    private static List<LivePostureDetailRow> buildAuditDetailRows(
        List<AuditSnapshot> snapshots,
        Datetime cutoff
    ) {
        List<LivePostureDetailRow> rows = new List<LivePostureDetailRow>();
        recordSetupAuditCutoffForTest(cutoff);

        for (AuditSnapshot snapshot : snapshots) {
            if (
                snapshot == null ||
                snapshot.createdDate == null ||
                snapshot.createdDate < cutoff ||
                !isSensitiveAuditChange(snapshot)
            ) {
                continue;
            }

            Boolean isCritical = isSecurityCriticalAuditChange(snapshot);
            rows.add(
                buildDetailRow(
                    'setup-audit:' + rows.size(),
                    firstNonBlank(
                        snapshot.action,
                        null,
                        'Sensitive Setup change'
                    ),
                    firstNonBlank(
                        snapshot.displayText,
                        snapshot.section,
                        'Review required'
                    ),
                    isCritical ? 'Security critical' : 'Sensitive',
                    'Setup change',
                    firstNonBlank(
                        snapshot.createdByName,
                        snapshot.createdByUsername,
                        'Setup Audit Trail'
                    ),
                    formatDatetimeValue(snapshot.createdDate),
                    isCritical ? 'High' : 'Medium'
                )
            );
        }

        return rows;
    }

    private static List<LivePostureDetailRow> buildCertificateDetailRows(
        List<CertificateScanner.CertificateRecord> certificateRecords,
        Boolean expiredOnly
    ) {
        List<LivePostureDetailRow> rows = new List<LivePostureDetailRow>();

        for (
            CertificateScanner.CertificateRecord certificateRecord : certificateRecords
        ) {
            if (
                certificateRecord == null ||
                certificateRecord.expirationDate == null
            ) {
                continue;
            }

            Integer daysUntilExpiry = Date.today()
                .daysBetween(certificateRecord.expirationDate);
            Boolean isExpired = daysUntilExpiry < 0;

            if (expiredOnly && !isExpired) {
                continue;
            }

            if (
                !expiredOnly &&
                (daysUntilExpiry < 0 ||
                daysUntilExpiry > CERTIFICATE_EXPIRY_WINDOW_DAYS)
            ) {
                continue;
            }

            rows.add(
                buildDetailRow(
                    'certificate:' + rows.size(),
                    firstNonBlank(
                        certificateRecord.masterLabel,
                        certificateRecord.developerName,
                        'Certificate'
                    ),
                    firstNonBlank(
                        certificateRecord.certificateType,
                        null,
                        'Certificate metadata'
                    ),
                    isExpired ? 'Expired' : 'Expiring soon',
                    'Certificate',
                    'Certificate',
                    formatDateValue(certificateRecord.expirationDate),
                    'High'
                )
            );
        }

        return rows;
    }

    private static List<LivePostureDetailRow> buildLicencePressureDetailRows(
        List<LicenceCapacitySnapshot> snapshots
    ) {
        List<LivePostureDetailRow> rows = new List<LivePostureDetailRow>();

        for (LicenceCapacitySnapshot snapshot : snapshots) {
            if (snapshot == null) {
                continue;
            }

            String severity = getAvailabilitySeverity(snapshot);

            if (String.isBlank(severity)) {
                continue;
            }

            Decimal totalLicences = getMeaningfulTotalLicences(
                snapshot.totalLicences
            );
            Decimal usedLicences = snapshot.usedLicences;
            Decimal remainingLicences = (totalLicences == null ||
                usedLicences == null)
                ? null
                : totalLicences - usedLicences;

            rows.add(
                buildDetailRow(
                    'licence:' + rows.size(),
                    firstNonBlank(
                        snapshot.licenceName,
                        snapshot.sourceType,
                        'Licence pool'
                    ),
                    'Used ' +
                        formatNumericValue(usedLicences) +
                        ' of ' +
                        formatNumericValue(totalLicences) +
                        ' | Remaining ' +
                        formatNumericValue(remainingLicences),
                    severity,
                    firstNonBlank(snapshot.sourceType, null, 'Licence'),
                    firstNonBlank(snapshot.sourceType, null, 'Licence source'),
                    formatDateValue(snapshot.expiryDate),
                    severity
                )
            );
        }

        return rows;
    }

    private static List<LivePostureDetailRow> buildApiAccessDetailRows(
        List<ApiAccessSnapshot> snapshots
    ) {
        List<LivePostureDetailRow> rows = new List<LivePostureDetailRow>();

        for (ApiAccessSnapshot snapshot : snapshots) {
            if (snapshot == null) {
                continue;
            }

            String risk = 'Info';
            String status = 'Integration-like';

            if (normalise(snapshot.profileName) == 'system administrator') {
                risk = 'High';
                status = 'Administrator';
            } else if (
                !isExpectedIntegrationUser(snapshot) &&
                isStaleLogin(snapshot.lastLoginDate)
            ) {
                risk = 'High';
                status = 'Stale login';
            } else if (!isExpectedIntegrationUser(snapshot)) {
                risk = 'Medium';
                status = 'Review user';
            }

            rows.add(
                buildDetailRow(
                    'api-access:' +
                        String.valueOf(snapshot.userId) +
                        ':' +
                        rows.size(),
                    buildUserTitle(snapshot.name, snapshot.username),
                    buildApiAccessDetailText(snapshot),
                    status,
                    'API access',
                    firstNonBlank(
                        snapshot.profileName,
                        snapshot.userType,
                        'User'
                    ),
                    formatDatetimeValue(snapshot.lastLoginDate),
                    risk
                )
            );
        }

        return rows;
    }

    private static List<LivePostureDetailRow> buildHighRiskPermissionDetailRows(
        List<HighRiskPermissionSnapshot> snapshots
    ) {
        List<LivePostureDetailRow> rows = new List<LivePostureDetailRow>();

        for (HighRiskPermissionSnapshot snapshot : snapshots) {
            if (
                snapshot == null ||
                snapshot.userId == null ||
                snapshot.permissionLabels == null ||
                snapshot.permissionLabels.isEmpty()
            ) {
                continue;
            }

            rows.add(
                buildDetailRow(
                    'high-risk-permission:' + String.valueOf(snapshot.userId),
                    buildUserTitle(snapshot.name, snapshot.username),
                    joinSortedValues(snapshot.permissionLabels, '; '),
                    'Active grant',
                    'High-risk permission',
                    'Profile / Permission Set',
                    '',
                    'High'
                )
            );
        }

        return rows;
    }

    private static List<LivePostureDetailRow> buildDelegatedAdminDetailRows(
        List<DelegatedAdminMemberSnapshot> snapshots
    ) {
        List<LivePostureDetailRow> rows = new List<LivePostureDetailRow>();

        for (DelegatedAdminMemberSnapshot snapshot : snapshots) {
            if (
                snapshot == null ||
                snapshot.isActive != true ||
                snapshot.isFrozen == true
            ) {
                continue;
            }

            rows.add(
                buildDetailRow(
                    'delegated-admin:' + String.valueOf(snapshot.userId),
                    buildUserTitle(snapshot.name, snapshot.username),
                    firstNonBlank(
                        snapshot.username,
                        null,
                        'Delegated admin member'
                    ),
                    'Active',
                    'Delegated admin',
            'DelegateGroupMember',
                    '',
                    'Medium'
                )
            );
        }

        return rows;
    }

    private static void attachDetailSupport(
        LivePostureCard card,
        Integer countValue,
        String detailLabel,
        List<LivePostureDetailRow> detailRows,
        String detailMessage
    ) {
        if (card == null) {
            return;
        }

        card.detailLabel = detailLabel;
        card.detailRows = new List<LivePostureDetailRow>();
        card.detailMessage = detailMessage;
        card.supportsDetail = false;
        card.isClickable = false;

        if (
            card.isAvailable != true ||
            countValue == null ||
            countValue <= 0 ||
            detailRows == null ||
            detailRows.isEmpty()
        ) {
            return;
        }

        Integer rowLimit = Math.min(MAX_CARD_DETAIL_ROWS, detailRows.size());

        for (Integer i = 0; i < rowLimit; i++) {
            card.detailRows.add(detailRows[i]);
        }

        if (detailRows.size() > MAX_CARD_DETAIL_ROWS) {
            card.detailMessage = combineMessages(
                card.detailMessage,
                'Showing the first ' +
                    String.valueOf(MAX_CARD_DETAIL_ROWS) +
                    ' safe rows for this live posture card.'
            );
        }

        card.supportsDetail = !card.detailRows.isEmpty();
        card.isClickable = card.supportsDetail;
    }

    private static LivePostureDetailRow buildDetailRow(
        String id,
        String title,
        String detail,
        String status,
        String type,
        String source,
        String dateValue,
        String risk
    ) {
        LivePostureDetailRow row = new LivePostureDetailRow();
        row.id = String.isBlank(id) ? 'live-posture-row' : id;
        row.title = sanitiseLiveText(title, 'Unknown');
        row.detail = sanitiseLiveText(detail, 'Not available');
        row.status = sanitiseLiveText(status, '');
        row.type = sanitiseLiveText(type, '');
        row.source = sanitiseLiveText(source, '');
        row.observedAt = sanitiseLiveText(dateValue, '');
        row.risk = sanitiseLiveText(risk, '');
        return row;
    }

    @TestVisible
    private static List<SessionSnapshot> getSessionSnapshots() {
        if (isForcedUnavailable(SOURCE_SESSIONS)) {
            throw new LivePostureUnavailableException(
                'Forced session failure.'
            );
        }

        if (Test.isRunningTest() && testSessionSnapshots != null) {
            return testSessionSnapshots;
        }

        Integer remainingRows = getAuthSessionRemainingRows();
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'AuthSession source is unavailable.'
            );
        }
        Integer payloadLimit = Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
        Integer probeLimit = payloadLimit + 1;
        List<AuthSession> sessionRows;
        if (Test.isRunningTest() && testAuthSessionRows != null) {
            sessionRows = new List<AuthSession>();
            for (AuthSession row : testAuthSessionRows) {
                if (sessionRows.size() == probeLimit) {
                    break;
                }
                sessionRows.add(row);
            }
        } else {
            sessionRows = [
                SELECT UsersId, IsCurrent
                FROM AuthSession
                WITH USER_MODE
                LIMIT :probeLimit
            ];
        }
        if (sessionRows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'AuthSession source exceeded safe query capacity.'
            );
        }

        Set<Id> userIds = new Set<Id>();

        for (AuthSession sessionRow : sessionRows) {
            if (sessionRow.UsersId != null) {
                userIds.add(sessionRow.UsersId);
            }
        }

        Map<Id, User> usersById = getSessionUsersById(userIds);

        List<SessionSnapshot> snapshots = new List<SessionSnapshot>();

        for (AuthSession sessionRow : sessionRows) {
            User userRecord = usersById.get(sessionRow.UsersId);
            SessionSnapshot snapshot = new SessionSnapshot();
            snapshot.userId = sessionRow.UsersId;
            snapshot.name = userRecord == null ? null : userRecord.Name;
            snapshot.username = userRecord == null ? null : userRecord.Username;
            snapshot.userActive = userRecord == null
                ? null
                : userRecord.IsActive;
            snapshot.profileName = userRecord == null ||
                userRecord.Profile == null
                ? null
                : userRecord.Profile.Name;
            snapshot.isCurrent =
                sessionRow.IsCurrent == null || sessionRow.IsCurrent;
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    @TestVisible
    private static Integer getAuthSessionRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testAuthSessionRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testAuthSessionRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Map<Id, User> getSessionUsersById(Set<Id> userIds) {
        Map<Id, User> usersById = new Map<Id, User>();
        if (userIds.isEmpty()) {
            return usersById;
        }

        Integer remainingRows = getSessionUserRemainingRows();
        if (userIds.size() > remainingRows) {
            throw new LivePostureUnavailableException(
                'Session user source is unavailable.'
            );
        }

        List<User> userRows;
        if (Test.isRunningTest() && testSessionUserRows != null) {
            userRows = testSessionUserRows;
        } else {
            userRows = [
                SELECT Id, Name, Username, IsActive, Profile.Name
                FROM User
                WHERE Id IN :userIds
                WITH USER_MODE
            ];
        }
        for (User userRecord : userRows) {
            if (
                userRecord == null ||
                userRecord.Id == null ||
                !userIds.contains(userRecord.Id) ||
                usersById.containsKey(userRecord.Id)
            ) {
                throw new LivePostureUnavailableException(
                    'Session user source is incomplete.'
                );
            }
            usersById.put(userRecord.Id, userRecord);
        }
        if (usersById.keySet() != userIds) {
            throw new LivePostureUnavailableException(
                'Session user source is incomplete.'
            );
        }
        return usersById;
    }

    @TestVisible
    private static Integer getSessionUserRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testSessionUserRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testSessionUserRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static List<UserStatusSnapshot> getUserStatusSnapshots() {
        if (isForcedUnavailable(SOURCE_USER_STATUS)) {
            throw new LivePostureUnavailableException(
                'Forced user status failure.'
            );
        }

        if (Test.isRunningTest() && testUserStatusSnapshots != null) {
            return testUserStatusSnapshots;
        }

        Map<String, Schema.SObjectField> fieldMap = UserLogin.SObjectType.getDescribe()
            .fields.getMap();
        if (
            !fieldMap.containsKey('UserId') || !fieldMap.containsKey('IsFrozen')
        ) {
            throw new LivePostureUnavailableException(
                'Required UserLogin fields are not safely available.'
            );
        }

        String lockFieldName = null;

        for (
            String candidate : new List<String>{
                'IsPasswordLocked',
                'IsLocked'
            }
        ) {
            if (fieldMap.containsKey(candidate)) {
                lockFieldName = candidate;
                break;
            }
        }
        if (Test.isRunningTest() && testUserStatusLockFieldUnavailable == true) {
            lockFieldName = null;
        }

        List<String> selectedFields = new List<String>{ 'UserId', 'IsFrozen' };

        if (!String.isBlank(lockFieldName)) {
            selectedFields.add(lockFieldName);
        }

        Integer remainingRows = getUserLoginRemainingRows();
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'UserLogin source is unavailable.'
            );
        }
        Integer payloadLimit = Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
        Integer probeLimit = payloadLimit + 1;
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM UserLogin LIMIT :probeLimit';
        List<SObject> rows = new List<SObject>();
        if (Test.isRunningTest() && testUserLoginRows != null) {
            for (SObject row : testUserLoginRows) {
                if (rows.size() == probeLimit) {
                    break;
                }
                rows.add(row);
            }
        } else {
            rows = Database.queryWithBinds(
                queryText,
                new Map<String, Object>{ 'probeLimit' => probeLimit },
                AccessLevel.USER_MODE
            );
        }
        if (rows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'UserLogin source exceeded safe query capacity.'
            );
        }
        Set<Id> userIds = new Set<Id>();

        for (SObject row : rows) {
            Id userId = readId(row, 'UserId');

            if (userId != null) {
                userIds.add(userId);
            }
        }

        Map<Id, User> usersById = getUserStatusUsersById(userIds);
        List<UserStatusSnapshot> snapshots = new List<UserStatusSnapshot>();

        for (SObject row : rows) {
            UserStatusSnapshot snapshot = new UserStatusSnapshot();
            snapshot.userId = readId(row, 'UserId');
            User userRecord = usersById.get(snapshot.userId);
            snapshot.name = userRecord == null ? null : userRecord.Name;
            snapshot.username = userRecord == null ? null : userRecord.Username;
            snapshot.isFrozen = readBoolean(row, 'IsFrozen');
            snapshot.lockFieldAvailable = !String.isBlank(lockFieldName);
            snapshot.isLocked = String.isBlank(lockFieldName)
                ? null
                : readBoolean(row, lockFieldName);
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    @TestVisible
    private static Integer getUserLoginRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testUserLoginRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testUserLoginRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Map<Id, User> getUserStatusUsersById(Set<Id> userIds) {
        Map<Id, User> usersById = new Map<Id, User>();
        if (userIds.isEmpty()) {
            return usersById;
        }

        Integer remainingRows = getUserStatusUserRemainingRows();
        if (userIds.size() > remainingRows) {
            throw new LivePostureUnavailableException(
                'User status user source is unavailable.'
            );
        }

        List<User> userRows;
        if (Test.isRunningTest() && testUserStatusUserRows != null) {
            userRows = testUserStatusUserRows;
        } else {
            userRows = [
                SELECT Id, Name, Username
                FROM User
                WHERE Id IN :userIds
                WITH USER_MODE
            ];
        }
        for (User userRecord : userRows) {
            if (
                userRecord == null ||
                userRecord.Id == null ||
                !userIds.contains(userRecord.Id) ||
                usersById.containsKey(userRecord.Id)
            ) {
                throw new LivePostureUnavailableException(
                    'User status user source is incomplete.'
                );
            }
            usersById.put(userRecord.Id, userRecord);
        }
        if (usersById.keySet() != userIds) {
            throw new LivePostureUnavailableException(
                'User status user source is incomplete.'
            );
        }
        return usersById;
    }

    @TestVisible
    private static Integer getUserStatusUserRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testUserStatusUserRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testUserStatusUserRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static List<LoginSnapshot> getLoginSnapshots() {
        if (isForcedUnavailable(SOURCE_LOGINS)) {
            throw new LivePostureUnavailableException('Forced login failure.');
        }

        if (Test.isRunningTest() && testLoginSnapshots != null) {
            return testLoginSnapshots;
        }

        Integer remainingRows = getLoginHistoryRemainingRows();
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'LoginHistory source is unavailable.'
            );
        }
        Integer payloadLimit = Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
        Integer probeLimit = payloadLimit + 1;
        Datetime cutoff = getLookbackCutoff();
        List<LoginHistory> loginRows = new List<LoginHistory>();
        if (Test.isRunningTest() && testLoginHistoryRows != null) {
            for (LoginHistory loginRow : testLoginHistoryRows) {
                if (loginRows.size() == probeLimit) {
                    break;
                }
                loginRows.add(loginRow);
            }
        } else {
            loginRows = [
                SELECT UserId, LoginTime, LoginType, Application, Status
                FROM LoginHistory
                WHERE LoginTime >= :cutoff
                WITH USER_MODE
                ORDER BY LoginTime DESC
                LIMIT :probeLimit
            ];
        }
        if (loginRows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'LoginHistory source exceeded safe query capacity.'
            );
        }

        Set<Id> userIds = new Set<Id>();
        for (LoginHistory loginRow : loginRows) {
            if (loginRow.UserId != null) {
                userIds.add(loginRow.UserId);
            }
        }

        Map<Id, User> usersById = getLoginUsersById(userIds);
        List<LoginSnapshot> snapshots = new List<LoginSnapshot>();

        for (LoginHistory loginRow : loginRows) {
            LoginSnapshot snapshot = new LoginSnapshot();
            snapshot.userId = loginRow.UserId;
            snapshot.username = usersById.containsKey(loginRow.UserId)
                ? usersById.get(loginRow.UserId).Username
                : null;
            snapshot.loginTime = loginRow.LoginTime;
            snapshot.loginType = loginRow.LoginType;
            snapshot.application = loginRow.Application;
            snapshot.status = loginRow.Status;
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    @TestVisible
    private static Integer getLoginHistoryRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testLoginHistoryRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testLoginHistoryRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Map<Id, User> getLoginUsersById(Set<Id> userIds) {
        Map<Id, User> usersById = new Map<Id, User>();
        if (userIds.isEmpty()) {
            return usersById;
        }

        Integer remainingRows = getLoginUserRemainingRows();
        if (userIds.size() > remainingRows) {
            throw new LivePostureUnavailableException(
                'Login user source is unavailable.'
            );
        }

        List<User> userRows;
        if (Test.isRunningTest() && testLoginUserRows != null) {
            userRows = testLoginUserRows;
        } else {
            userRows = [
                SELECT Id, Username
                FROM User
                WHERE Id IN :userIds
                WITH USER_MODE
            ];
        }
        for (User userRecord : userRows) {
            if (
                userRecord == null ||
                userRecord.Id == null ||
                !userIds.contains(userRecord.Id) ||
                usersById.containsKey(userRecord.Id)
            ) {
                throw new LivePostureUnavailableException(
                    'Login user source is incomplete.'
                );
            }
            usersById.put(userRecord.Id, userRecord);
        }
        if (usersById.keySet() != userIds) {
            throw new LivePostureUnavailableException(
                'Login user source is incomplete.'
            );
        }
        return usersById;
    }

    @TestVisible
    private static Integer getLoginUserRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testLoginUserRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testLoginUserRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static List<AuditSnapshot> getAuditSnapshots() {
        return getAuditAcquisition(getLookbackCutoff()).snapshots;
    }

    private static AuditAcquisition getAuditAcquisition(Datetime cutoff) {
        AuditAcquisition acquisition = new AuditAcquisition();
        if (isForcedUnavailable(SOURCE_SETUP_AUDIT)) {
            throw new LivePostureUnavailableException('Forced audit failure.');
        }

        if (Test.isRunningTest() && testAuditSnapshots != null) {
            acquisition.snapshots = testAuditSnapshots;
            acquisition.returnedPopulation = testAuditSnapshots.size();
            acquisition.evaluatedPopulation = testAuditSnapshots.size();
            acquisition.sourcePopulation = testAuditSnapshots.size();
            return acquisition;
        }

        Map<String, Schema.SObjectType> objectMap = Schema.getGlobalDescribe();
        if (!objectMap.containsKey('SetupAuditTrail')) {
            throw new LivePostureUnavailableException(
                'SetupAuditTrail is not safely available.'
            );
        }

        Map<String, Schema.SObjectField> fieldMap = objectMap.get(
                'SetupAuditTrail'
            )
            .getDescribe()
            .fields.getMap();
        if (!fieldMap.containsKey('CreatedDate')) {
            throw new LivePostureUnavailableException(
                'SetupAuditTrail.CreatedDate is not safely available.'
            );
        }

        List<String> selectedFields = new List<String>{ 'Id', 'CreatedDate' };
        addFieldIfAvailable(selectedFields, fieldMap, 'Action');
        addFieldIfAvailable(selectedFields, fieldMap, 'Display');
        addFieldIfAvailable(selectedFields, fieldMap, 'Section');
        addFieldIfAvailable(selectedFields, fieldMap, 'CreatedById');

        try {
            acquisition.sourcePopulation = getSetupAuditSourcePopulation(
                cutoff
            );
        } catch (Exception countException) {
            // COUNT is disclosure-only. A failed count does not block the detail read.
            acquisition.sourcePopulation = null;
        }

        Integer remainingRows = getSetupAuditRemainingRows();
        Integer probeLimit = Math.min(
            MAX_AUDIT_ROWS + 1,
            Math.max(0, remainingRows)
        );
        if (probeLimit == 0) {
            throw new LivePostureUnavailableException(
                'Setup Audit Trail source is unavailable.'
            );
        }
        recordSetupAuditCutoffForTest(cutoff);
        String queryText =
            'SELECT ' +
            String.join(selectedFields, ', ') +
            ' FROM SetupAuditTrail WHERE CreatedDate >= :cutoff' +
            ' ORDER BY CreatedDate DESC LIMIT :probeLimit';
        List<SObject> rows = new List<SObject>();
        if (Test.isRunningTest() && testSetupAuditRows != null) {
            testSetupAuditDetailQueryAttempted = true;
            for (SObject row : testSetupAuditRows) {
                if (rows.size() == probeLimit) {
                    break;
                }
                rows.add(row);
            }
        } else {
            rows = Database.queryWithBinds(
                queryText,
                new Map<String, Object>{
                    'cutoff' => cutoff,
                    'probeLimit' => probeLimit
                },
                AccessLevel.USER_MODE
            );
        }
        acquisition.returnedPopulation = rows.size();
        acquisition.evaluatedPopulation = Math.min(
            rows.size(),
            MAX_AUDIT_ROWS
        );
        acquisition.knownPopulationExceedsReturned =
            acquisition.sourcePopulation != null &&
            acquisition.sourcePopulation > rows.size();
        Boolean bucketFull = rows.size() == probeLimit;
        acquisition.isComplete =
            !bucketFull &&
            !acquisition.knownPopulationExceedsReturned;
        acquisition.probeRowProvesMore =
            rows.size() > acquisition.evaluatedPopulation ||
            acquisition.knownPopulationExceedsReturned;

        List<SObject> evaluatedRows = new List<SObject>();
        for (Integer index = 0; index < acquisition.evaluatedPopulation; index++) {
            SObject row = rows[index];
            if (row == null) {
                throw new LivePostureUnavailableException(
                    'Setup Audit Trail source is incomplete.'
                );
            }
            evaluatedRows.add(row);
        }
        Set<Id> createdByIds = new Set<Id>();

        for (SObject row : evaluatedRows) {
            Id createdById = readId(row, 'CreatedById');

            if (createdById != null) {
                createdByIds.add(createdById);
            }
        }

        Map<Id, User> usersById = getCreatedByUsersById(createdByIds);

        for (SObject row : evaluatedRows) {
            AuditSnapshot snapshot = new AuditSnapshot();
            snapshot.createdDate = readDatetime(row, 'CreatedDate');
            snapshot.action = readString(row, 'Action');
            snapshot.displayText = sanitiseAuditText(
                readString(row, 'Display')
            );
            snapshot.section = readString(row, 'Section');
            User createdByUser = usersById.get(readId(row, 'CreatedById'));
            snapshot.createdByName = createdByUser == null
                ? null
                : createdByUser.Name;
            snapshot.createdByUsername = createdByUser == null
                ? null
                : createdByUser.Username;
            acquisition.snapshots.add(snapshot);
        }

        return acquisition;
    }

    private static Integer getSetupAuditSourcePopulation(Datetime cutoff) {
        recordSetupAuditCutoffForTest(cutoff);
        if (Test.isRunningTest()) {
            if (testSetupAuditCountFailure == true) {
                throw new LivePostureUnavailableException(
                    'Setup Audit Trail count is unavailable.'
                );
            }
            if (testSetupAuditSourcePopulationOverride != null) {
                return testSetupAuditSourcePopulationOverride;
            }
            if (testSetupAuditRows != null) {
                return testSetupAuditRows.size();
            }
        }
        return Database.countQueryWithBinds(
            'SELECT COUNT() FROM SetupAuditTrail WHERE CreatedDate >= :cutoff',
            new Map<String, Object>{ 'cutoff' => cutoff },
            AccessLevel.USER_MODE
        );
    }

    private static void recordSetupAuditCutoffForTest(Datetime cutoff) {
        if (Test.isRunningTest() && testSetupAuditCutoffs != null) {
            testSetupAuditCutoffs.add(cutoff);
        }
    }

    @TestVisible
    private static Integer getSetupAuditRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testSetupAuditRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testSetupAuditRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Map<Id, User> getCreatedByUsersById(Set<Id> createdByIds) {
        Map<Id, User> usersById = new Map<Id, User>();
        if (createdByIds.isEmpty()) {
            return usersById;
        }

        Integer remainingRows = getCreatedByUserRemainingRows();
        if (createdByIds.size() > remainingRows) {
            throw new LivePostureUnavailableException(
                'Setup Audit Trail actor source is unavailable.'
            );
        }

        List<User> userRows;
        if (Test.isRunningTest() && testCreatedByUserRows != null) {
            userRows = testCreatedByUserRows;
        } else {
            userRows = [
                SELECT Id, Name, Username
                FROM User
                WHERE Id IN :createdByIds
                WITH USER_MODE
            ];
        }
        for (User userRecord : userRows) {
            if (
                userRecord == null ||
                userRecord.Id == null ||
                !createdByIds.contains(userRecord.Id) ||
                usersById.containsKey(userRecord.Id)
            ) {
                throw new LivePostureUnavailableException(
                    'Setup Audit Trail actor source is incomplete.'
                );
            }
            usersById.put(userRecord.Id, userRecord);
        }
        if (usersById.keySet() != createdByIds) {
            throw new LivePostureUnavailableException(
                'Setup Audit Trail actor source is incomplete.'
            );
        }
        return usersById;
    }

    @TestVisible
    private static Integer getCreatedByUserRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testCreatedByUserRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testCreatedByUserRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    private static CertificateScanner.CertificateData getCertificateData() {
        if (isForcedUnavailable(SOURCE_CERTIFICATES)) {
            throw new LivePostureUnavailableException(
                'Forced certificate failure.'
            );
        }

        if (Test.isRunningTest() && testCertificateDataOverride != null) {
            return testCertificateDataOverride;
        }

        return CertificateScanner.collectCertificateData();
    }

    @TestVisible
    private static List<LicenceCapacitySnapshot> getLicenceCapacitySnapshots() {
        if (isForcedUnavailable(SOURCE_LICENCES)) {
            throw new LivePostureUnavailableException(
                'Forced licence failure.'
            );
        }

        if (Test.isRunningTest() && testLicenceSnapshots != null) {
            return testLicenceSnapshots;
        }

        List<LicenceCapacitySnapshot> snapshots = new List<LicenceCapacitySnapshot>();

        try {
            snapshots.addAll(querySalesforceUserLicences());
        } catch (Exception ex) {
            snapshots.add(null);
        }

        try {
            snapshots.addAll(queryPermissionSetLicences());
        } catch (Exception ex) {
            snapshots.add(null);
        }

        try {
            snapshots.addAll(queryPackageLicences());
        } catch (Exception ex) {
            snapshots.add(null);
        }

        return snapshots;
    }

    @TestVisible
    private static List<ApiAccessSnapshot> getApiAccessSnapshots(
        LivePostureRequestContext requestContext
    ) {
        if (isForcedUnavailable(SOURCE_API_ACCESS)) {
            throw new LivePostureUnavailableException(
                'Forced API access failure.'
            );
        }

        if (Test.isRunningTest() && testApiAccessSnapshots != null) {
            return testApiAccessSnapshots;
        }

        List<User> activeUsers = requestContext.getActiveUsers();
        if (isForcedUnavailable(SOURCE_API_ACCESS + 'Downstream')) {
            throw new LivePostureUnavailableException(
                'Forced API access downstream failure.'
            );
        }

        Set<Id> profileIds = new Set<Id>();
        Set<Id> userIds = new Set<Id>();

        for (User userRecord : activeUsers) {
            userIds.add(userRecord.Id);
            if (userRecord.ProfileId != null) {
                profileIds.add(userRecord.ProfileId);
            }
        }

        Map<Id, Boolean> profileApiEnabledById = getApiProfileEnabledById(
            profileIds
        );
        requestContext.apiProfileGap = buildProfileCoverageGap(
            activeUsers,
            profileApiEnabledById.keySet()
        );

        Map<Id, List<String>> permissionSetNamesByUserId = getApiPermissionSetNamesByUserId(
            userIds
        );
        List<ApiAccessSnapshot> snapshots = new List<ApiAccessSnapshot>();

        for (User userRecord : activeUsers) {
            Boolean profileApiEnabled = userRecord.ProfileId == null
                ? null
                : profileApiEnabledById.get(userRecord.ProfileId);
            List<String> permissionSetNames = permissionSetNamesByUserId.containsKey(
                    userRecord.Id
                )
                ? permissionSetNamesByUserId.get(userRecord.Id)
                : new List<String>();

            if (profileApiEnabled != true && permissionSetNames.isEmpty()) {
                continue;
            }

            ApiAccessSnapshot snapshot = new ApiAccessSnapshot();
            snapshot.userId = userRecord.Id;
            snapshot.name = userRecord.Name;
            snapshot.username = userRecord.Username;
            snapshot.profileName = userRecord.Profile == null
                ? null
                : userRecord.Profile.Name;
            snapshot.userType = userRecord.UserType;
            snapshot.lastLoginDate = userRecord.LastLoginDate;
            snapshot.profileApiEnabled = profileApiEnabled;
            snapshot.permissionSetNames = permissionSetNames;
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    @TestVisible
    private static Map<Id, Boolean> getApiProfileEnabledById(
        Set<Id> profileIds
    ) {
        Map<Id, Boolean> profileApiEnabledById = new Map<Id, Boolean>();
        if (profileIds.isEmpty()) {
            return profileApiEnabledById;
        }

        Integer remainingRows = getApiProfileRemainingRows();
        Integer requiredProfileRows = profileIds.size();
        if (requiredProfileRows > remainingRows) {
            throw new LivePostureUnavailableException(
                'API access profile source is unavailable.'
            );
        }

        List<Profile> profileRows;
        if (Test.isRunningTest() && testApiProfileRows != null) {
            profileRows = testApiProfileRows;
        } else {
            profileRows = [
                SELECT Id, PermissionsApiEnabled
                FROM Profile
                WHERE Id IN :profileIds
                WITH USER_MODE
            ];
        }

        for (Profile profileRecord : profileRows) {
            Id profileId = readId(profileRecord, 'Id');
            if (
                !profileIds.contains(profileId) ||
                profileApiEnabledById.containsKey(profileId)
            ) {
                continue;
            }
            Object apiPermission = null;
            try {
                apiPermission = profileRecord.get('PermissionsApiEnabled');
            } catch (Exception ex) {
                continue;
            }
            if (apiPermission instanceof Boolean) {
                profileApiEnabledById.put(profileId, (Boolean) apiPermission);
            }
        }
        if (profileApiEnabledById.isEmpty()) {
            throw new LivePostureUnavailableException(
                'API access profile source is unavailable.'
            );
        }

        return profileApiEnabledById;
    }

    @TestVisible
    private static Integer getApiProfileRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testApiProfileRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testApiProfileRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    private static List<HighRiskPermissionSnapshot> getHighRiskPermissionSnapshots(
        LivePostureRequestContext requestContext
    ) {
        if (isForcedUnavailable(SOURCE_HIGH_RISK_PERMISSIONS)) {
            throw new LivePostureUnavailableException(
                'Forced high-risk permission failure.'
            );
        }

        if (Test.isRunningTest() && testHighRiskPermissionSnapshots != null) {
            return testHighRiskPermissionSnapshots;
        }

        List<User> activeUsers = requestContext.getActiveUsers();
        if (
            isForcedUnavailable(SOURCE_HIGH_RISK_PERMISSIONS + 'Downstream')
        ) {
            throw new LivePostureUnavailableException(
                'Forced high-risk permission downstream failure.'
            );
        }

        Set<Id> userIds = new Set<Id>();
        Set<Id> profileIds = new Set<Id>();
        Map<Id, User> activeUsersById = new Map<Id, User>();

        for (User userRecord : activeUsers) {
            userIds.add(userRecord.Id);
            activeUsersById.put(userRecord.Id, userRecord);
            if (userRecord.ProfileId != null) {
                profileIds.add(userRecord.ProfileId);
            }
        }

        Map<Id, Set<String>> permissionLabelsByUserId = new Map<Id, Set<String>>();
        Map<String, String> profileFieldsByLabel = getHighRiskPermissionFields(
            'Profile'
        );
        Map<String, String> permissionSetFieldsByLabel = getHighRiskPermissionFields(
            'PermissionSet'
        );
        if (
            Test.isRunningTest() &&
            testHighRiskPermissionSetFieldsUnavailable == true
        ) {
            permissionSetFieldsByLabel.clear();
        }

        if (
            profileFieldsByLabel.isEmpty() &&
            permissionSetFieldsByLabel.isEmpty()
        ) {
            throw new LivePostureUnavailableException(
                'No safe high-risk permission fields are available.'
            );
        }
        if (!profileIds.isEmpty() && profileFieldsByLabel.isEmpty()) {
            throw new LivePostureUnavailableException(
                'High-risk permission profile source is unavailable.'
            );
        }

        Set<Id> readableProfileIds = new Set<Id>();
        if (!profileIds.isEmpty() && !profileFieldsByLabel.isEmpty()) {
            Map<Id, Set<String>> labelsByProfileId = new Map<Id, Set<String>>();

            for (
                SObject row : getHighRiskProfileRows(
                    profileIds,
                    profileFieldsByLabel
                )
            ) {
                readableProfileIds.add(readId(row, 'Id'));
                Set<String> labels = new Set<String>();

                for (String label : profileFieldsByLabel.keySet()) {
                    if (
                        readBoolean(row, profileFieldsByLabel.get(label)) ==
                        true
                    ) {
                        labels.add(label);
                    }
                }

                if (!labels.isEmpty()) {
                    labelsByProfileId.put(readId(row, 'Id'), labels);
                }
            }

            for (User userRecord : activeUsers) {
                if (!labelsByProfileId.containsKey(userRecord.ProfileId)) {
                    continue;
                }

                Set<String> labels = new Set<String>();
                labels.addAll(labelsByProfileId.get(userRecord.ProfileId));
                permissionLabelsByUserId.put(userRecord.Id, labels);
            }
        }
        requestContext.highRiskProfileGap = buildProfileCoverageGap(
            activeUsers,
            readableProfileIds
        );

        if (!permissionSetFieldsByLabel.isEmpty() && !userIds.isEmpty()) {
            Map<Id, Set<String>> labelsByPermissionSetId = new Map<Id, Set<String>>();
            for (
                SObject row : getHighRiskPermissionSetRows(
                    permissionSetFieldsByLabel
                )
            ) {
                Set<String> labels = new Set<String>();

                for (String label : permissionSetFieldsByLabel.keySet()) {
                    if (
                        readBoolean(
                            row,
                            permissionSetFieldsByLabel.get(label)
                        ) == true
                    ) {
                        labels.add(label);
                    }
                }

                if (!labels.isEmpty()) {
                    labelsByPermissionSetId.put(readId(row, 'Id'), labels);
                }
            }

            if (!labelsByPermissionSetId.isEmpty()) {
                for (
                    PermissionSetAssignment assignmentRecord : getHighRiskPermissionSetAssignmentRows(
                        userIds,
                        labelsByPermissionSetId
                    )
                ) {
                    if (
                        !permissionLabelsByUserId.containsKey(
                            assignmentRecord.AssigneeId
                        )
                    ) {
                        permissionLabelsByUserId.put(
                            assignmentRecord.AssigneeId,
                            new Set<String>()
                        );
                    }

                    permissionLabelsByUserId.get(assignmentRecord.AssigneeId)
                        .addAll(
                            labelsByPermissionSetId.get(
                                assignmentRecord.PermissionSetId
                            )
                        );
                }
            }
        }

        List<HighRiskPermissionSnapshot> snapshots = new List<HighRiskPermissionSnapshot>();

        for (Id userId : permissionLabelsByUserId.keySet()) {
            HighRiskPermissionSnapshot snapshot = new HighRiskPermissionSnapshot();
            snapshot.userId = userId;
            User userRecord = activeUsersById.get(userId);
            snapshot.name = userRecord == null ? null : userRecord.Name;
            snapshot.username = userRecord == null ? null : userRecord.Username;
            snapshot.permissionLabels = permissionLabelsByUserId.get(userId);
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    @TestVisible
    private static List<PermissionSetAssignment> getHighRiskPermissionSetAssignmentRows(
        Set<Id> userIds,
        Map<Id, Set<String>> labelsByPermissionSetId
    ) {
        Integer remainingRows = getHighRiskPermissionSetAssignmentRemainingRows();
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'High-risk permission set assignment source is unavailable.'
            );
        }

        Integer payloadLimit = calculateHighRiskPermissionSetAssignmentPayloadLimit(
            remainingRows
        );
        Integer probeLimit = payloadLimit + 1;
        List<PermissionSetAssignment> assignmentRows;
        if (Test.isRunningTest() && testHighRiskPermissionSetAssignmentRows != null) {
            assignmentRows = new List<PermissionSetAssignment>();
            for (
                Integer rowIndex = 0;
                rowIndex < testHighRiskPermissionSetAssignmentRows.size() &&
                rowIndex < probeLimit;
                rowIndex++
            ) {
                assignmentRows.add(testHighRiskPermissionSetAssignmentRows[rowIndex]);
            }
        } else {
            assignmentRows = [
                SELECT AssigneeId, PermissionSetId
                FROM PermissionSetAssignment
                WHERE
                    AssigneeId IN :userIds
                    AND PermissionSetId IN :labelsByPermissionSetId.keySet()
                WITH USER_MODE
                LIMIT :probeLimit
            ];
        }

        if (assignmentRows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'High-risk permission set assignment source exceeded safe query capacity.'
            );
        }

        return assignmentRows;
    }

    @TestVisible
    private static Integer getHighRiskPermissionSetAssignmentRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testHighRiskPermissionSetAssignmentRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testHighRiskPermissionSetAssignmentRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Integer calculateHighRiskPermissionSetAssignmentPayloadLimit(
        Integer remainingRows
    ) {
        return Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
    }

    @TestVisible
    private static List<SObject> getHighRiskPermissionSetRows(
        Map<String, String> permissionSetFieldsByLabel
    ) {
        if (permissionSetFieldsByLabel.isEmpty()) {
            return new List<SObject>();
        }

        List<String> selectedFields = new List<String>{ 'Id' };
        selectedFields.addAll(permissionSetFieldsByLabel.values());

        Integer remainingRows = getHighRiskPermissionSetRemainingRows();
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'High-risk permission set source is unavailable.'
            );
        }

        Integer payloadLimit = calculateHighRiskPermissionSetPayloadLimit(
            remainingRows
        );
        Integer probeLimit = payloadLimit + 1;
        List<SObject> permissionSetRows;
        if (Test.isRunningTest() && testHighRiskPermissionSetRows != null) {
            permissionSetRows = new List<SObject>();
            for (
                Integer rowIndex = 0;
                rowIndex < testHighRiskPermissionSetRows.size() &&
                rowIndex < probeLimit;
                rowIndex++
            ) {
                permissionSetRows.add(testHighRiskPermissionSetRows[rowIndex]);
            }
        } else {
            String permissionSetQuery =
                'SELECT ' +
                String.join(selectedFields, ', ') +
                ' FROM PermissionSet WHERE IsOwnedByProfile = false LIMIT :probeLimit';
            permissionSetRows = Database.queryWithBinds(
                permissionSetQuery,
                new Map<String, Object>{ 'probeLimit' => probeLimit },
                AccessLevel.USER_MODE
            );
        }

        if (permissionSetRows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'High-risk permission set source exceeded safe query capacity.'
            );
        }

        return permissionSetRows;
    }

    @TestVisible
    private static Integer getHighRiskPermissionSetRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testHighRiskPermissionSetRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testHighRiskPermissionSetRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Integer calculateHighRiskPermissionSetPayloadLimit(
        Integer remainingRows
    ) {
        return Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
    }

    @TestVisible
    private static List<SObject> getHighRiskProfileRows(
        Set<Id> profileIds,
        Map<String, String> profileFieldsByLabel
    ) {
        if (profileIds.isEmpty() || profileFieldsByLabel.isEmpty()) {
            return new List<SObject>();
        }

        List<String> profilePermissionFields = new List<String>();
        profilePermissionFields.addAll(profileFieldsByLabel.values());
        String profileQuery =
            'SELECT Id, ' +
            String.join(profilePermissionFields, ', ') +
            ' FROM Profile WHERE Id IN :profileIds';

        Integer remainingRows = getHighRiskProfileRemainingRows();
        Integer requiredProfileRows = profileIds.size();
        if (requiredProfileRows > remainingRows) {
            throw new LivePostureUnavailableException(
                'High-risk permission profile source is unavailable.'
            );
        }

        List<SObject> profileRows;
        if (Test.isRunningTest() && testHighRiskProfileRows != null) {
            profileRows = testHighRiskProfileRows;
        } else {
            profileRows = Database.queryWithBinds(
                profileQuery,
                new Map<String, Object>{ 'profileIds' => profileIds },
                AccessLevel.USER_MODE
            );
        }

        Set<Id> returnedProfileIds = new Set<Id>();
        List<SObject> readableRows = new List<SObject>();
        for (SObject row : profileRows) {
            Id profileId = readId(row, 'Id');
            if (
                !profileIds.contains(profileId) ||
                returnedProfileIds.contains(profileId)
            ) {
                continue;
            }
            Boolean hasUsableEvidence = true;
            for (String fieldName : profileFieldsByLabel.values()) {
                try {
                    if (!(row.get(fieldName) instanceof Boolean)) {
                        hasUsableEvidence = false;
                        break;
                    }
                } catch (Exception ex) {
                    hasUsableEvidence = false;
                    break;
                }
            }
            if (hasUsableEvidence) {
                returnedProfileIds.add(profileId);
                readableRows.add(row);
            }
        }
        if (readableRows.isEmpty()) {
            throw new LivePostureUnavailableException(
                'High-risk permission profile source is unavailable.'
            );
        }

        return readableRows;
    }

    @TestVisible
    private static Integer getHighRiskProfileRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testHighRiskProfileRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testHighRiskProfileRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    private static List<DelegatedAdminMemberSnapshot> getDelegatedAdminMemberSnapshots() {
        if (isForcedUnavailable(SOURCE_DELEGATED_ADMIN)) {
            throw new LivePostureUnavailableException(
                'Forced delegated admin failure.'
            );
        }

        if (Test.isRunningTest() && testDelegatedAdminMemberSnapshots != null) {
            return testDelegatedAdminMemberSnapshots;
        }

        String queryText =
            'SELECT UserOrGroupId FROM DelegateGroupMember LIMIT ' +
            String.valueOf(MAX_QUERY_ROWS);
        HttpRequest request = new HttpRequest();
        request.setMethod('GET');
        request.setTimeout(20000);
        request.setEndpoint(
            SecuritySelfCalloutEndpoint.calloutPrefix() +
            DELEGATED_ADMIN_TOOLING_QUERY_PATH +
            EncodingUtil.urlEncode(queryText, 'UTF-8').replace('+', '%20')
        );
        HttpResponse response = new Http().send(request);
        Integer statusCode = response.getStatusCode();
        String responseBody = response.getBody();
        if (
            statusCode == 401 ||
            statusCode == 403 ||
            statusCode == 404 ||
            (statusCode == 400 &&
            responseBody != null &&
            responseBody.contains('INVALID_TYPE')) ||
            statusCode < 200 ||
            statusCode > 299
        ) {
            throw new LivePostureUnavailableException(
                'Delegated group membership is unavailable.'
            );
        }
        Map<String, Object> payload = (Map<String, Object>) JSON.deserializeUntyped(
            responseBody
        );
        Object recordsValue = payload.get('records');
        if (
            !(recordsValue instanceof List<Object>) ||
            String.valueOf(payload.get('done')) != 'true'
        ) {
            throw new LivePostureUnavailableException(
                'Delegated group membership is unavailable.'
            );
        }
        List<Object> membershipRows = (List<Object>) recordsValue;
        Set<Id> userIds = new Set<Id>();

        for (Object rowValue : membershipRows) {
            if (!(rowValue instanceof Map<String, Object>)) {
                throw new LivePostureUnavailableException(
                    'Delegated group membership is unavailable.'
                );
            }
            Map<String, Object> membershipRow = (Map<String, Object>) rowValue;
            Id memberId = safeId(
                membershipRow.get('UserOrGroupId') == null
                    ? null
                    : String.valueOf(membershipRow.get('UserOrGroupId'))
            );
            if (
                memberId != null &&
                memberId.getSObjectType() == User.SObjectType
            ) {
                Id userId = memberId;
                userIds.add(userId);
            }
        }

        if (userIds.isEmpty()) {
            return new List<DelegatedAdminMemberSnapshot>();
        }

        Map<Id, User> usersById = getDelegatedAdminUsersById(userIds);
        Map<Id, Boolean> frozenByUserId = getFrozenStatusByUserId(userIds);
        List<DelegatedAdminMemberSnapshot> snapshots = new List<DelegatedAdminMemberSnapshot>();

        for (Object rowValue : membershipRows) {
            Map<String, Object> membershipRow = (Map<String, Object>) rowValue;
            Id userId = safeId(
                membershipRow.get('UserOrGroupId') == null
                    ? null
                    : String.valueOf(membershipRow.get('UserOrGroupId'))
            );
            if (!userIds.contains(userId)) {
                continue;
            }
            User userRecord = usersById.get(userId);

            DelegatedAdminMemberSnapshot snapshot = new DelegatedAdminMemberSnapshot();
            snapshot.userId = userId;
            snapshot.name = userRecord.Name;
            snapshot.username = userRecord.Username;
            snapshot.isActive = userRecord.IsActive;
            snapshot.isFrozen = frozenByUserId.get(userId);
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    private static Id safeId(String value) {
        try {
            return String.isBlank(value) ? null : (Id) value;
        } catch (Exception ignored) {
            return null;
        }
    }

    @TestVisible
    private static Map<Id, User> getDelegatedAdminUsersById(Set<Id> userIds) {
        Map<Id, User> usersById = new Map<Id, User>();
        if (userIds.isEmpty()) {
            return usersById;
        }

        Integer remainingRows = getDelegatedAdminUserRemainingRows();
        Integer requiredRows = userIds.size();
        if (requiredRows > remainingRows) {
            throw new LivePostureUnavailableException(
                'Delegated admin user source is unavailable.'
            );
        }

        List<User> userRows;
        if (Test.isRunningTest() && testDelegatedAdminUserRows != null) {
            userRows = testDelegatedAdminUserRows;
        } else {
            userRows = [
                SELECT Id, Name, Username, IsActive
                FROM User
                WHERE Id IN :userIds
                WITH USER_MODE
            ];
        }

        for (User userRecord : userRows) {
            if (
                userRecord == null ||
                !userIds.contains(userRecord.Id) ||
                usersById.containsKey(userRecord.Id)
            ) {
                throw new LivePostureUnavailableException(
                    'Delegated admin user source is incomplete.'
                );
            }
            usersById.put(userRecord.Id, userRecord);
        }
        if (usersById.keySet() != userIds) {
            throw new LivePostureUnavailableException(
                'Delegated admin user source is incomplete.'
            );
        }

        return usersById;
    }

    @TestVisible
    private static Integer getDelegatedAdminUserRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testDelegatedAdminUserRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testDelegatedAdminUserRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Map<Id, Boolean> getFrozenStatusByUserId(Set<Id> userIds) {
        Map<Id, Boolean> frozenByUserId = new Map<Id, Boolean>();

        if (userIds == null || userIds.isEmpty()) {
            return frozenByUserId;
        }

        Integer remainingRows = getDelegatedAdminUserLoginRemainingRows();
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'Delegated admin login source is unavailable.'
            );
        }

        Integer payloadLimit = Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
        Integer probeLimit = payloadLimit + 1;
        List<UserLogin> loginRows;
        if (Test.isRunningTest() && testDelegatedAdminUserLoginRows != null) {
            loginRows = new List<UserLogin>();
            for (UserLogin row : testDelegatedAdminUserLoginRows) {
                if (loginRows.size() == probeLimit) {
                    break;
                }
                loginRows.add(row);
            }
        } else {
            loginRows = [
                SELECT UserId, IsFrozen
                FROM UserLogin
                WHERE UserId IN :userIds
                WITH USER_MODE
                LIMIT :probeLimit
            ];
        }

        if (loginRows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'Delegated admin login source exceeded safe query capacity.'
            );
        }
        for (UserLogin loginRecord : loginRows) {
            if (
                loginRecord == null ||
                loginRecord.UserId == null ||
                loginRecord.IsFrozen == null ||
                !userIds.contains(loginRecord.UserId) ||
                frozenByUserId.containsKey(loginRecord.UserId)
            ) {
                throw new LivePostureUnavailableException(
                    'Delegated admin login source is incomplete.'
                );
            }
            frozenByUserId.put(loginRecord.UserId, loginRecord.IsFrozen);
        }
        if (frozenByUserId.keySet() != userIds) {
            throw new LivePostureUnavailableException(
                'Delegated admin login source is incomplete.'
            );
        }

        return frozenByUserId;
    }

    @TestVisible
    private static Integer getDelegatedAdminUserLoginRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testDelegatedAdminUserLoginRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testDelegatedAdminUserLoginRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Integer getLicenceRemainingRows(Integer testOverride) {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() && testOverride != null
            ? Math.min(liveRemainingRows, Math.max(0, testOverride))
            : liveRemainingRows;
    }

    @TestVisible
    private static List<LicenceCapacitySnapshot> querySalesforceUserLicences() {
        List<LicenceCapacitySnapshot> snapshots = new List<LicenceCapacitySnapshot>();
        Map<String, Schema.SObjectField> fieldMap = UserLicense.SObjectType.getDescribe()
            .fields.getMap();
        List<String> selectedFields = new List<String>{ 'Id' };
        addFieldIfAvailable(selectedFields, fieldMap, 'Name');
        addFieldIfAvailable(selectedFields, fieldMap, 'TotalLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'UsedLicenses');

        Integer remainingRows = getLicenceRemainingRows(
            testUserLicenceRemainingRowsOverride
        );
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'Salesforce user licence source is unavailable.'
            );
        }
        Integer payloadLimit = Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
        Integer probeLimit = payloadLimit + 1;
        List<SObject> rows;
        if (Test.isRunningTest() && testUserLicenceRows != null) {
            rows = new List<SObject>();
            for (
                Integer rowIndex = 0;
                rowIndex < testUserLicenceRows.size() && rowIndex < probeLimit;
                rowIndex++
            ) {
                rows.add(testUserLicenceRows[rowIndex]);
            }
        } else {
            rows = Database.query(
                'SELECT ' +
                    String.join(selectedFields, ', ') +
                    ' FROM UserLicense WITH USER_MODE ORDER BY Id LIMIT ' +
                    String.valueOf(probeLimit)
            );
        }
        if (rows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'Salesforce user licence source exceeded safe query capacity.'
            );
        }

        for (SObject row : rows) {
            LicenceCapacitySnapshot snapshot = new LicenceCapacitySnapshot();
            snapshot.sourceType = 'Salesforce User License';
            snapshot.licenceName = readString(row, 'Name');
            snapshot.totalLicences = readDecimal(row, 'TotalLicenses');
            snapshot.usedLicences = readDecimal(row, 'UsedLicenses');
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    @TestVisible
    private static List<LicenceCapacitySnapshot> queryPermissionSetLicences() {
        List<LicenceCapacitySnapshot> snapshots = new List<LicenceCapacitySnapshot>();
        Map<String, Schema.SObjectField> fieldMap = PermissionSetLicense.SObjectType.getDescribe()
            .fields.getMap();
        List<String> selectedFields = new List<String>{ 'Id' };
        addFieldIfAvailable(selectedFields, fieldMap, 'MasterLabel');
        addFieldIfAvailable(selectedFields, fieldMap, 'DeveloperName');
        addFieldIfAvailable(selectedFields, fieldMap, 'TotalLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'UsedLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'ExpirationDate');

        Integer remainingRows = getLicenceRemainingRows(
            testPermissionSetLicenceRemainingRowsOverride
        );
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'Permission set licence source is unavailable.'
            );
        }
        Integer payloadLimit = Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
        Integer probeLimit = payloadLimit + 1;
        List<SObject> rows;
        if (Test.isRunningTest() && testPermissionSetLicenceRows != null) {
            rows = new List<SObject>();
            for (
                Integer rowIndex = 0;
                rowIndex < testPermissionSetLicenceRows.size() &&
                rowIndex < probeLimit;
                rowIndex++
            ) {
                rows.add(testPermissionSetLicenceRows[rowIndex]);
            }
        } else {
            rows = Database.query(
                'SELECT ' +
                    String.join(selectedFields, ', ') +
                    ' FROM PermissionSetLicense WITH USER_MODE ORDER BY Id LIMIT ' +
                    String.valueOf(probeLimit)
            );
        }
        if (rows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'Permission set licence source exceeded safe query capacity.'
            );
        }

        for (SObject row : rows) {
            LicenceCapacitySnapshot snapshot = new LicenceCapacitySnapshot();
            snapshot.sourceType = 'Permission Set License';
            snapshot.licenceName = firstNonBlank(
                readString(row, 'MasterLabel'),
                readString(row, 'DeveloperName'),
                'Permission Set License'
            );
            snapshot.totalLicences = readDecimal(row, 'TotalLicenses');
            snapshot.usedLicences = readDecimal(row, 'UsedLicenses');
            snapshot.expiryDate = readDate(row, 'ExpirationDate');
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    @TestVisible
    private static List<LicenceCapacitySnapshot> queryPackageLicences() {
        List<LicenceCapacitySnapshot> snapshots = new List<LicenceCapacitySnapshot>();
        Map<String, Schema.SObjectType> objectMap = Schema.getGlobalDescribe();
        if (!objectMap.containsKey('PackageLicense')) {
            return snapshots;
        }

        Map<String, Schema.SObjectField> fieldMap = objectMap.get(
                'PackageLicense'
            )
            .getDescribe()
            .fields.getMap();
        List<String> selectedFields = new List<String>{ 'Id' };
        addFieldIfAvailable(selectedFields, fieldMap, 'NamespacePrefix');
        addFieldIfAvailable(selectedFields, fieldMap, 'AllowedLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'UsedLicenses');
        addFieldIfAvailable(selectedFields, fieldMap, 'ExpirationDate');

        Integer remainingRows = getLicenceRemainingRows(
            testPackageLicenceRemainingRowsOverride
        );
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'Package licence source is unavailable.'
            );
        }
        Integer payloadLimit = Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
        Integer probeLimit = payloadLimit + 1;
        List<SObject> rows;
        if (Test.isRunningTest() && testPackageLicenceRows != null) {
            rows = new List<SObject>();
            for (
                Integer rowIndex = 0;
                rowIndex < testPackageLicenceRows.size() &&
                rowIndex < probeLimit;
                rowIndex++
            ) {
                rows.add(testPackageLicenceRows[rowIndex]);
            }
        } else {
            rows = Database.query(
                'SELECT ' +
                    String.join(selectedFields, ', ') +
                    ' FROM PackageLicense WITH USER_MODE ORDER BY Id LIMIT ' +
                    String.valueOf(probeLimit)
            );
        }
        if (rows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'Package licence source exceeded safe query capacity.'
            );
        }

        for (SObject row : rows) {
            LicenceCapacitySnapshot snapshot = new LicenceCapacitySnapshot();
            snapshot.sourceType = 'Package License';
            snapshot.licenceName = firstNonBlank(
                readString(row, 'NamespacePrefix'),
                null,
                'Package License'
            );
            snapshot.totalLicences = readDecimal(row, 'AllowedLicenses');
            snapshot.usedLicences = readDecimal(row, 'UsedLicenses');
            snapshot.expiryDate = readDate(row, 'ExpirationDate');
            snapshots.add(snapshot);
        }

        return snapshots;
    }

    @TestVisible
    private static Map<Id, List<String>> getApiPermissionSetNamesByUserId(
        Set<Id> userIds
    ) {
        Map<Id, List<String>> permissionSetNamesByUserId = new Map<Id, List<String>>();

        if (userIds == null || userIds.isEmpty()) {
            return permissionSetNamesByUserId;
        }

        Map<Id, String> permissionSetNamesById = new Map<Id, String>();
        Integer remainingRows = getApiPermissionSetRemainingRows();
        if (remainingRows == 0) {
            throw new LivePostureUnavailableException(
                'API access permission set source is unavailable.'
            );
        }

        Integer payloadLimit = calculateApiPermissionSetPayloadLimit(
            remainingRows
        );
        Integer probeLimit = payloadLimit + 1;
        List<PermissionSet> permissionSetRows;

        if (Test.isRunningTest() && testApiPermissionSetRows != null) {
            permissionSetRows = new List<PermissionSet>();
            permissionSetRows.addAll(testApiPermissionSetRows);
        } else {
            permissionSetRows = [
                SELECT Id, Name, Label
                FROM PermissionSet
                WHERE PermissionsApiEnabled = TRUE AND IsOwnedByProfile = FALSE
                WITH USER_MODE
                LIMIT :probeLimit
            ];
        }

        if (permissionSetRows.size() > payloadLimit) {
            throw new LivePostureUnavailableException(
                'API access permission set source exceeded safe query capacity.'
            );
        }

        for (PermissionSet permissionSetRecord : permissionSetRows) {
            permissionSetNamesById.put(
                permissionSetRecord.Id,
                String.isBlank(permissionSetRecord.Label)
                    ? permissionSetRecord.Name
                    : permissionSetRecord.Label
            );
        }

        if (permissionSetNamesById.isEmpty()) {
            return permissionSetNamesByUserId;
        }

        Integer assignmentRemainingRows = getApiPermissionSetAssignmentRemainingRows();
        if (assignmentRemainingRows == 0) {
            throw new LivePostureUnavailableException(
                'API access permission set assignment source is unavailable.'
            );
        }

        Integer assignmentPayloadLimit = calculateApiPermissionSetAssignmentPayloadLimit(
            assignmentRemainingRows
        );
        Integer assignmentProbeLimit = assignmentPayloadLimit + 1;
        List<PermissionSetAssignment> assignmentRows;

        if (Test.isRunningTest() && testApiPermissionSetAssignmentRows != null) {
            assignmentRows = new List<PermissionSetAssignment>();
            for (
                Integer rowIndex = 0;
                rowIndex < testApiPermissionSetAssignmentRows.size() &&
                rowIndex < assignmentProbeLimit;
                rowIndex++
            ) {
                assignmentRows.add(testApiPermissionSetAssignmentRows[rowIndex]);
            }
        } else {
            assignmentRows = [
                SELECT AssigneeId, PermissionSetId
                FROM PermissionSetAssignment
                WHERE
                    AssigneeId IN :userIds
                    AND PermissionSetId IN :permissionSetNamesById.keySet()
                WITH USER_MODE
                LIMIT :assignmentProbeLimit
            ];
        }

        if (assignmentRows.size() > assignmentPayloadLimit) {
            throw new LivePostureUnavailableException(
                'API access permission set assignment source exceeded safe query capacity.'
            );
        }

        for (PermissionSetAssignment assignmentRecord : assignmentRows) {
            if (
                !permissionSetNamesByUserId.containsKey(
                    assignmentRecord.AssigneeId
                )
            ) {
                permissionSetNamesByUserId.put(
                    assignmentRecord.AssigneeId,
                    new List<String>()
                );
            }

            permissionSetNamesByUserId.get(assignmentRecord.AssigneeId)
                .add(
                    permissionSetNamesById.get(assignmentRecord.PermissionSetId)
                );
        }

        return permissionSetNamesByUserId;
    }

    @TestVisible
    private static Integer getApiPermissionSetRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testApiPermissionSetRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testApiPermissionSetRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Integer calculateApiPermissionSetPayloadLimit(
        Integer remainingRows
    ) {
        return Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
    }

    @TestVisible
    private static Integer getApiPermissionSetAssignmentRemainingRows() {
        Integer liveRemainingRows = Math.max(
            0,
            Limits.getLimitQueryRows() - Limits.getQueryRows()
        );
        return Test.isRunningTest() &&
            testApiPermissionSetAssignmentRemainingRowsOverride != null
            ? Math.min(
                  liveRemainingRows,
                  Math.max(0, testApiPermissionSetAssignmentRemainingRowsOverride)
              )
            : liveRemainingRows;
    }

    @TestVisible
    private static Integer calculateApiPermissionSetAssignmentPayloadLimit(
        Integer remainingRows
    ) {
        return Math.min(
            MAX_QUERY_ROWS,
            Math.max(0, remainingRows - 1)
        );
    }

    private static Map<String, String> getHighRiskPermissionFields(
        String objectApiName
    ) {
        Map<String, Schema.SObjectType> objectMap = Schema.getGlobalDescribe();
        if (!objectMap.containsKey(objectApiName)) {
            return new Map<String, String>();
        }

        Map<String, Schema.SObjectField> fieldMap = objectMap.get(objectApiName)
            .getDescribe()
            .fields.getMap();
        Map<String, String> fieldsByLabel = new Map<String, String>();
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'Manage Users',
            'PermissionsManageUsers'
        );
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'Reset User Passwords and Unlock Users',
            'PermissionsResetPasswords'
        );
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'Manage Profiles and Permission Sets',
            'PermissionsManageProfilesPermissionsets'
        );
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'View All Users',
            'PermissionsViewAllUsers'
        );
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'Modify All Data',
            'PermissionsModifyAllData'
        );
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'View All Data',
            'PermissionsViewAllData'
        );
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'Export Reports',
            'PermissionsExportReport'
        );
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'Weekly Data Export',
            'PermissionsWeeklyDataExport'
        );
        if (
            !fieldsByLabel.containsKey('Weekly Data Export') &&
            fieldMap.containsKey('PermissionsDataExport')
        ) {
            fieldsByLabel.put('Weekly Data Export', 'PermissionsDataExport');
        }
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'Query All Files',
            'PermissionsQueryAllFiles'
        );
        addFieldIfAvailable(
            fieldsByLabel,
            fieldMap,
            'Manage Login Access Policies',
            'PermissionsManageLoginAccessPolicies'
        );
        return fieldsByLabel;
    }

    private static ProfileCoverageGap buildProfileCoverageGap(
        List<User> activeUsers,
        Set<Id> readableProfileIds
    ) {
        ProfileCoverageGap gap = new ProfileCoverageGap();
        gap.assessedUsers = activeUsers.size();
        for (User userRecord : activeUsers) {
            if (
                userRecord.ProfileId != null &&
                readableProfileIds.contains(userRecord.ProfileId)
            ) {
                continue;
            }
            gap.unreadableUsers++;
            String userType = String.isBlank(userRecord.UserType)
                ? 'Unknown'
                : userRecord.UserType.trim().replaceAll('[^A-Za-z]', '');
            if (String.isBlank(userType)) {
                userType = 'Unknown';
            } else if (userType.length() > 40) {
                userType = userType.substring(0, 40);
            }
            gap.unreadableByUserType.put(
                userType,
                (gap.unreadableByUserType.containsKey(userType)
                    ? gap.unreadableByUserType.get(userType)
                    : 0) + 1
            );
        }
        return gap;
    }

    private static String buildProfileCoverageWarning(
        ProfileCoverageGap gap,
        String permissionLabel
    ) {
        if (gap == null || gap.unreadableUsers == 0) {
            return null;
        }
        List<String> userTypes = new List<String>();
        userTypes.addAll(gap.unreadableByUserType.keySet());
        userTypes.sort();
        List<String> breakdown = new List<String>();
        Integer displayedTypes = Math.min(5, userTypes.size());
        for (Integer i = 0; i < displayedTypes; i++) {
            String userType = userTypes[i];
            breakdown.add(
                userType +
                    ': ' +
                    String.valueOf(gap.unreadableByUserType.get(userType))
            );
        }
        if (userTypes.size() > displayedTypes) {
            breakdown.add(
                '+' + String.valueOf(userTypes.size() - displayedTypes) + ' other types'
            );
        }
        return 'Profile-based ' +
            permissionLabel +
            ' could not be checked for ' +
            String.valueOf(gap.unreadableUsers) +
            ' of ' +
            String.valueOf(gap.assessedUsers) +
            ' active users (' +
            String.join(breakdown, ', ') +
            '). Permission Set evidence was still checked, so this count may be understated.';
    }

    private static LivePostureCard buildCountCard(
        String key,
        String label,
        String windowLabel,
        Integer countValue,
        String severity,
        String summary
    ) {
        LivePostureCard card = new LivePostureCard();
        card.key = key;
        card.label = label;
        card.windowLabel = windowLabel;
        card.countValue = countValue == null
            ? null
            : Decimal.valueOf(countValue);
        card.displayValue = countValue == null
            ? '0'
            : String.valueOf(countValue);
        card.severity = severity;
        card.status = 'Ready';
        card.summary = summary;
        card.warning = null;
        card.isAvailable = true;
        card.isClickable = false;
        card.supportsDetail = false;
        card.detailLabel = null;
        card.detailMessage = null;
        card.detailRows = new List<LivePostureDetailRow>();
        return card;
    }

    private static void addUnavailableCards(
        LivePostureResponse response,
        List<String> keys,
        List<String> labels,
        String windowLabel,
        String warning
    ) {
        if (response == null || keys == null || labels == null) {
            return;
        }

        Integer cardCount = keys.size() < labels.size()
            ? keys.size()
            : labels.size();
        for (Integer index = 0; index < cardCount; index++) {
            response.cards.add(
                buildUnavailableCard(
                    keys[index],
                    labels[index],
                    windowLabel,
                    warning
                )
            );
        }
        addWarning(response, warning);
    }

    private static LivePostureCard buildUnavailableCard(
        String key,
        String label,
        String windowLabel,
        String warning
    ) {
        LivePostureCard card = new LivePostureCard();
        card.key = key;
        card.label = label;
        card.windowLabel = windowLabel;
        card.countValue = null;
        card.displayValue = 'Unavailable';
        card.severity = 'Low';
        card.status = 'Unavailable';
        card.summary = 'This live source could not be queried safely right now.';
        card.warning = warning;
        card.isAvailable = false;
        card.isClickable = false;
        card.supportsDetail = false;
        card.detailLabel = null;
        card.detailMessage = warning;
        card.detailRows = new List<LivePostureDetailRow>();
        return card;
    }

    private static void addWarning(
        LivePostureResponse response,
        String warning
    ) {
        if (response == null || String.isBlank(warning)) {
            return;
        }

        if (!response.warnings.contains(warning)) {
            response.warnings.add(warning);
        }
    }

    private static String combineMessages(
        String primaryMessage,
        String secondaryMessage
    ) {
        if (String.isBlank(primaryMessage)) {
            return secondaryMessage;
        }

        if (String.isBlank(secondaryMessage)) {
            return primaryMessage;
        }

        return primaryMessage + ' ' + secondaryMessage;
    }

    private static String buildUserTitle(String name, String username) {
        return firstNonBlank(name, username, 'Unknown user');
    }

    private static String buildApiAccessDetailText(ApiAccessSnapshot snapshot) {
        List<String> parts = new List<String>();

        if (!String.isBlank(snapshot == null ? null : snapshot.username)) {
            parts.add(snapshot.username);
        }

        if (
            snapshot != null &&
            snapshot.permissionSetNames != null &&
            !snapshot.permissionSetNames.isEmpty()
        ) {
            Set<String> permissionSetNames = new Set<String>();
            permissionSetNames.addAll(snapshot.permissionSetNames);
            parts.add(
                'Permission sets: ' + joinSortedValues(permissionSetNames, '; ')
            );
        }

        return parts.isEmpty()
            ? 'API access visible in the current org.'
            : sanitiseLiveText(
                  String.join(parts, ' | '),
                  'API access visible in the current org.'
              );
    }

    private static String joinSortedValues(
        Set<String> values,
        String delimiter
    ) {
        if (values == null || values.isEmpty()) {
            return '';
        }

        List<String> orderedValues = new List<String>();

        for (String value : values) {
            if (!String.isBlank(value)) {
                orderedValues.add(value);
            }
        }

        orderedValues.sort();
        return String.join(
            orderedValues,
            String.isBlank(delimiter) ? ', ' : delimiter
        );
    }

    private static String formatDatetimeValue(Datetime value) {
        return value == null ? '' : value.format('yyyy-MM-dd HH:mm');
    }

    private static String formatDateValue(Date value) {
        return value == null ? '' : value.format();
    }

    private static String formatNumericValue(Decimal value) {
        return value == null
            ? 'Not available'
            : String.valueOf(value.setScale(0));
    }

    private static Datetime getLookbackCutoff() {
        return System.now().addHours(-LOOKBACK_HOURS);
    }

    private static Boolean isSuccessfulLogin(String status) {
        return normalise(status) == 'success';
    }

    private static Boolean isSensitiveAuditChange(AuditSnapshot snapshot) {
        String searchText = getAuditSearchText(snapshot);
        return searchText.contains('user') ||
            searchText.contains('profile') ||
            searchText.contains('permission') ||
            searchText.contains('connected app') ||
            searchText.contains('oauth') ||
            searchText.contains('login') ||
            searchText.contains('session') ||
            searchText.contains('security') ||
            searchText.contains('named credential') ||
            searchText.contains('external credential') ||
            searchText.contains('certificate') ||
            searchText.contains('remote site') ||
            searchText.contains('cors') ||
            searchText.contains('content security policy') ||
            searchText.contains('csp') ||
            searchText.contains('site') ||
            searchText.contains('network') ||
            searchText.contains('experience');
    }

    private static Boolean isSecurityCriticalAuditChange(
        AuditSnapshot snapshot
    ) {
        String searchText = getAuditSearchText(snapshot);
        return searchText.contains('profile') ||
            searchText.contains('permission') ||
            searchText.contains('security') ||
            searchText.contains('session') ||
            searchText.contains('login') ||
            searchText.contains('oauth') ||
            searchText.contains('connected app') ||
            searchText.contains('named credential') ||
            searchText.contains('external credential') ||
            searchText.contains('certificate');
    }

    private static String getAuditSearchText(AuditSnapshot snapshot) {
        if (snapshot == null) {
            return '';
        }

        return normalise(
            String.valueOf(snapshot.action) +
                ' ' +
                String.valueOf(snapshot.displayText) +
                ' ' +
                String.valueOf(snapshot.section)
        );
    }

    private static String getAvailabilitySeverity(
        LicenceCapacitySnapshot snapshot
    ) {
        Decimal totalLicences = getMeaningfulTotalLicences(
            snapshot == null ? null : snapshot.totalLicences
        );
        Decimal usedLicences = snapshot == null ? null : snapshot.usedLicences;

        if (totalLicences == null || usedLicences == null) {
            return null;
        }

        Decimal remainingLicences = totalLicences - usedLicences;

        if (usedLicences > totalLicences || remainingLicences <= 0) {
            return 'High';
        }

        Decimal remainingPercent = (remainingLicences / totalLicences) * 100;

        if (
            remainingLicences <= LOW_AVAILABILITY_COUNT_THRESHOLD ||
            remainingPercent <= LOW_AVAILABILITY_PERCENT_THRESHOLD
        ) {
            return 'Medium';
        }

        return null;
    }

    private static Decimal getMeaningfulTotalLicences(Decimal totalLicences) {
        if (totalLicences == null || totalLicences <= 0) {
            return null;
        }

        if (totalLicences < 0) {
            return null;
        }

        return totalLicences;
    }

    private static Boolean isExpectedIntegrationUser(
        ApiAccessSnapshot snapshot
    ) {
        if (snapshot == null) {
            return false;
        }

        if (normalise(snapshot.userType) == 'automatedprocess') {
            return true;
        }

        return containsIntegrationSignal(snapshot.username) ||
            containsIntegrationSignal(snapshot.name) ||
            containsIntegrationSignal(snapshot.profileName) ||
            containsApiOnlySignal(snapshot.profileName);
    }

    private static Boolean containsIntegrationSignal(String value) {
        return normalise(value).contains('integration');
    }

    private static Boolean containsApiOnlySignal(String value) {
        String normalisedValue = normalise(value);
        return normalisedValue.contains('api only') ||
            normalisedValue.contains('api user');
    }

    private static Boolean isStaleLogin(Datetime lastLoginDate) {
        return lastLoginDate == null ||
            lastLoginDate < System.now().addDays(-STALE_LOGIN_DAYS);
    }

    private static Boolean isForcedUnavailable(String sourceKey) {
        return Test.isRunningTest() &&
            forcedUnavailableSources.contains(sourceKey);
    }

    @TestVisible
    private static String firstAvailableFieldName(
        Map<String, Schema.SObjectField> fieldMap,
        List<String> candidates
    ) {
        for (String candidate : candidates) {
            if (fieldMap.containsKey(candidate)) {
                return candidate;
            }
        }

        return null;
    }

    private static void addFieldIfAvailable(
        List<String> selectedFields,
        Map<String, Schema.SObjectField> fieldMap,
        String fieldName
    ) {
        if (
            fieldMap.containsKey(fieldName) &&
            !selectedFields.contains(fieldName)
        ) {
            selectedFields.add(fieldName);
        }
    }

    private static void addFieldIfAvailable(
        Map<String, String> fieldsByLabel,
        Map<String, Schema.SObjectField> fieldMap,
        String label,
        String fieldName
    ) {
        if (fieldMap.containsKey(fieldName)) {
            fieldsByLabel.put(label, fieldName);
        }
    }

    @TestVisible
    private static Id readId(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : (Id) value;
        } catch (Exception ex) {
            return null;
        }
    }

    @TestVisible
    private static Boolean readBoolean(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);

            if (value == null) {
                return null;
            }

            if (value instanceof Boolean) {
                return (Boolean) value;
            }

            return String.valueOf(value).trim().toLowerCase() == 'true';
        } catch (Exception ex) {
            return null;
        }
    }

    @TestVisible
    private static String readString(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            return value == null ? null : String.valueOf(value);
        } catch (Exception ex) {
            return null;
        }
    }

    @TestVisible
    private static Decimal readDecimal(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            if (value == null) {
                return null;
            }

            if (value instanceof Decimal) {
                return (Decimal) value;
            }

            return Decimal.valueOf(String.valueOf(value));
        } catch (Exception ex) {
            return null;
        }
    }

    @TestVisible
    private static Date readDate(SObject row, String fieldName) {
        try {
            Object value = row == null ? null : row.get(fieldName);
            if (value == null) {
                return null;
            }

            if (value instanceof Date) {
                return (Date) value;
            }

            String textValue = String.valueOf(value).trim();
            return String.isBlank(textValue)
                ? null
                : Date.valueOf(textValue.left(10));
        } catch (Exception ex) {
            return null;
        }
    }

    @TestVisible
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
        return SecurityIpAddressSanitizer.redact(output).left(255);
    }

    private static String sanitiseLiveText(String value, String fallbackValue) {
        String sanitisedValue = sanitiseAuditText(value);
        return String.isBlank(sanitisedValue) ? fallbackValue : sanitisedValue;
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

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
