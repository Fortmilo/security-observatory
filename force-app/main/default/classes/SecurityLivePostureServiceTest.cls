@IsTest(SeeAllData=false)
private class SecurityLivePostureServiceTest {
    @IsTest
    static void sessionSourceHeadroomBoundariesAndReset() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows, SecurityLivePostureService.getAuthSessionRemainingRows());
            Id currentUserId = UserInfo.getUserId();
            List<User> currentUsers = [
                SELECT Id FROM User WHERE Id = :currentUserId WITH USER_MODE
            ];
            System.assertEquals(1, currentUsers.size());
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                SecurityLivePostureService.testAuthSessionRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getAuthSessionRemainingRows()
                );
            }

            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 0;
            SecurityLivePostureService.testAuthSessionRows = new List<AuthSession>();
            Integer queriesBefore = Limits.getQueries();
            assertSessionSnapshotsRejected('source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 1;
            System.assertEquals(0, SecurityLivePostureService.getSessionSnapshots().size());
            seedEmptyOverrides();
            SecurityLivePostureService.testSessionSnapshots = null;
            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 1;
            SecurityLivePostureService.testAuthSessionRows = new List<AuthSession>();
            System.assertEquals(
                '0',
                findCard(SecurityLivePostureService.getLivePosture(), 'live.sessions.active_now').displayValue
            );
            SecurityLivePostureService.testAuthSessionRows = new List<AuthSession>{
                buildAuthSessionRow(null, false),
                buildAuthSessionRow(null, true)
            };
            assertSessionSnapshotsRejected('exceeded safe query capacity');
            assertSessionUnavailable(SecurityLivePostureService.getLivePosture());
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 2;
            SecurityLivePostureService.testAuthSessionRows = new List<AuthSession>{
                buildAuthSessionRow(null, false),
                buildAuthSessionRow(null, true),
                null
            };
            assertSessionSnapshotsRejected('exceeded safe query capacity');
            System.assertEquals(queriesBefore, Limits.getQueries());

            seedEmptyOverrides();
            SecurityLivePostureService.testSessionSnapshots = null;
            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 0;
            assertSessionUnavailable(SecurityLivePostureService.getLivePosture());
            SecurityLivePostureService.testSessionSnapshots = new List<SecurityLivePostureService.SessionSnapshot>();
            System.assertEquals(0, SecurityLivePostureService.getSessionSnapshots().size());

            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(null, SecurityLivePostureService.testAuthSessionRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testAuthSessionRows);
            System.assertEquals(null, SecurityLivePostureService.testSessionUserRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testSessionUserRows);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sessionProbeRejectsBeforeEnrichmentAndSnapshots() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testSessionSnapshots = null;
            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 2;
            SecurityLivePostureService.testAuthSessionRows = new List<AuthSession>{
                buildAuthSessionRow(UserInfo.getUserId(), true),
                null
            };
            SecurityLivePostureService.testSessionUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertSessionSnapshotsRejected('exceeded safe query capacity');
            System.assertEquals(queriesBefore, Limits.getQueries());
            assertSessionUnavailable(SecurityLivePostureService.getLivePosture());
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void completeSessionSourcePreservesCountsAndDetails() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testSessionSnapshots = null;
            Id userId = UserInfo.getUserId();
            User adminUser = buildSessionUserRow(
                userId,
                'Session Admin',
                'session.admin@example.test',
                false,
                'System Administrator'
            );
            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 6;
            SecurityLivePostureService.testAuthSessionRows = new List<AuthSession>{
                buildAuthSessionRow(userId, true),
                buildAuthSessionRow(userId, true),
                buildAuthSessionRow(userId, false),
                buildAuthSessionRow(null, true),
                buildAuthSessionRow(null, false)
            };
            SecurityLivePostureService.testSessionUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testSessionUserRows = new List<User>{ adminUser };
            Integer queriesBefore = Limits.getQueries();
            List<SecurityLivePostureService.SessionSnapshot> snapshots = SecurityLivePostureService.getSessionSnapshots();
            System.assertEquals(5, snapshots.size());
            System.assertEquals(true, snapshots[0].isCurrent);
            System.assertEquals(true, snapshots[1].isCurrent);
            System.assertEquals(false, snapshots[2].isCurrent);
            System.assertEquals(null, snapshots[3].userId);
            System.assertEquals(adminUser.Name, snapshots[0].name);
            System.assertEquals(adminUser.Username, snapshots[0].username);
            System.assertEquals(false, snapshots[0].userActive);
            System.assertEquals('System Administrator', snapshots[0].profileName);
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard activeCard = findCard(response, 'live.sessions.active_now');
            SecurityLivePostureService.LivePostureCard adminCard = findCard(response, 'live.sessions.admin_now');
            SecurityLivePostureService.LivePostureCard inactiveCard = findCard(response, 'live.sessions.inactive_user_now');
            System.assertEquals('3', activeCard.displayValue);
            System.assertEquals('2', adminCard.displayValue);
            System.assertEquals('1', inactiveCard.displayValue);
            System.assertEquals(3, activeCard.detailRows.size());
            System.assertEquals(2, adminCard.detailRows.size());
            System.assertEquals(1, inactiveCard.detailRows.size());
            System.assertEquals(adminUser.Name, adminCard.detailRows[0].title);
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testSessionSnapshots = new List<SecurityLivePostureService.SessionSnapshot>{
                buildSessionSnapshot(null, null, null, null)
            };
            System.assertEquals(null, SecurityLivePostureService.getSessionSnapshots()[0].isCurrent);
            System.assertEquals(
                '1',
                findCard(SecurityLivePostureService.getLivePosture(), 'live.sessions.active_now').displayValue
            );
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testSessionSnapshots = null;
            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 3;
            SecurityLivePostureService.testAuthSessionRows = new List<AuthSession>{
                buildAuthSessionRow(null, true),
                buildAuthSessionRow(null, false),
                null
            };
            assertSessionSnapshotsRejected('exceeded safe query capacity');
            System.assertEquals(queriesBefore, Limits.getQueries());
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sessionEnrichmentRequiresCurrentCapacityAndExactIds() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows, SecurityLivePostureService.getSessionUserRemainingRows());
            Id userId = UserInfo.getUserId();
            User actualUser = [
                SELECT Id, Name, Username, IsActive, Profile.Name
                FROM User WHERE Id = :userId WITH USER_MODE
            ];
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                SecurityLivePostureService.testSessionUserRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getSessionUserRemainingRows()
                );
            }
            Set<Id> requested = new Set<Id>{ userId };
            SecurityLivePostureService.testSessionUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertSessionUsersRejected(requested, 'source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());
            System.assertEquals(0, SecurityLivePostureService.getSessionUsersById(new Set<Id>()).size());
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testSessionUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testSessionUserRows = new List<User>{ actualUser };
            User returned = SecurityLivePostureService.getSessionUsersById(requested).get(userId);
            System.assertEquals(actualUser.Name, returned.Name);
            System.assertEquals(actualUser.Username, returned.Username);
            System.assertEquals(actualUser.IsActive, returned.IsActive);
            System.assertEquals(actualUser.Profile.Name, returned.Profile.Name);
            SecurityLivePostureService.testSessionUserRows = new List<User>();
            assertSessionUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testSessionUserRows = new List<User>{
                new User(Id = createSyntheticUserId(949))
            };
            assertSessionUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testSessionUserRows = new List<User>{ actualUser, actualUser };
            assertSessionUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testSessionUserRows = new List<User>{ new User() };
            assertSessionUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testSessionUserRows = new List<User>{ null };
            assertSessionUsersRejected(requested, 'source is incomplete');
            System.assertEquals(queriesBefore, Limits.getQueries());
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sessionEnrichmentFailureClosesAllThreeCards() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testSessionSnapshots = null;
            SecurityLivePostureService.testAuthSessionRemainingRowsOverride = 2;
            SecurityLivePostureService.testAuthSessionRows = new List<AuthSession>{
                buildAuthSessionRow(UserInfo.getUserId(), true)
            };
            SecurityLivePostureService.testSessionUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertSessionSnapshotsRejected('user source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());
            assertSessionUnavailable(SecurityLivePostureService.getLivePosture());

            SecurityLivePostureService.testSessionUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testSessionUserRows = new List<User>();
            assertSessionUnavailable(SecurityLivePostureService.getLivePosture());
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void userStatusSourceHeadroomBoundariesAndReset() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows, SecurityLivePostureService.getUserLoginRemainingRows());
            Id currentUserId = UserInfo.getUserId();
            List<User> currentUsers = [
                SELECT Id FROM User WHERE Id = :currentUserId WITH USER_MODE
            ];
            System.assertEquals(1, currentUsers.size());
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                SecurityLivePostureService.testUserLoginRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getUserLoginRemainingRows()
                );
            }

            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 0;
            SecurityLivePostureService.testUserLoginRows = new List<SObject>();
            Integer queriesBefore = Limits.getQueries();
            assertUserStatusSnapshotsRejected('source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 1;
            System.assertEquals(0, SecurityLivePostureService.getUserStatusSnapshots().size());
            SecurityLivePostureService.testUserLoginRows = new List<SObject>{ null, null };
            assertUserStatusSnapshotsRejected('exceeded safe query capacity');
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 3;
            SecurityLivePostureService.testUserLoginRows = new List<SObject>{
                buildUserLoginRow(null, false, false),
                buildUserLoginRow(null, false, false)
            };
            System.assertEquals(2, SecurityLivePostureService.getUserStatusSnapshots().size());
            System.assertEquals(queriesBefore, Limits.getQueries());

            seedEmptyOverrides();
            SecurityLivePostureService.testUserStatusSnapshots = null;
            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 0;
            assertUserStatusUnavailable(SecurityLivePostureService.getLivePosture());
            SecurityLivePostureService.testUserStatusSnapshots = new List<SecurityLivePostureService.UserStatusSnapshot>();
            System.assertEquals(0, SecurityLivePostureService.getUserStatusSnapshots().size());

            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(null, SecurityLivePostureService.testUserLoginRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testUserLoginRows);
            System.assertEquals(null, SecurityLivePostureService.testUserStatusUserRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testUserStatusUserRows);
            System.assertEquals(null, SecurityLivePostureService.testUserStatusLockFieldUnavailable);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void userStatusProbeRejectsBeforeEnrichmentAndSnapshots() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testUserStatusSnapshots = null;
            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 2;
            SecurityLivePostureService.testUserLoginRows = new List<SObject>{
                buildUserLoginRow(UserInfo.getUserId(), true, true),
                null,
                null
            };
            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertUserStatusSnapshotsRejected('exceeded safe query capacity');
            System.assertEquals(queriesBefore, Limits.getQueries());
            assertUserStatusUnavailable(SecurityLivePostureService.getLivePosture());
            // The null probe row would fail if enrichment or snapshot construction ran.
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void completeUserStatusPreservesCardsAndNullUserSemantics() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testUserStatusSnapshots = null;
            Id userId = UserInfo.getUserId();
            User actualUser = [SELECT Id, Name, Username FROM User WHERE Id = :userId WITH USER_MODE];
            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 4;
            SecurityLivePostureService.testUserLoginRows = new List<SObject>{
                buildUserLoginRow(userId, true, true),
                buildUserLoginRow(userId, false, false),
                buildUserLoginRow(null, true, true)
            };
            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testUserStatusUserRows = new List<User>{ actualUser };
            List<SecurityLivePostureService.UserStatusSnapshot> snapshots = SecurityLivePostureService.getUserStatusSnapshots();
            System.assertEquals(3, snapshots.size());
            System.assertEquals(userId, snapshots[0].userId);
            System.assertEquals(userId, snapshots[1].userId);
            System.assertEquals(null, snapshots[2].userId);
            System.assertEquals(actualUser.Name, snapshots[0].name);
            System.assertEquals(actualUser.Username, snapshots[0].username);
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard frozen = findCard(response, 'live.users.frozen_now');
            System.assertEquals(true, frozen.isAvailable);
            System.assertEquals('1', frozen.displayValue);
            System.assertEquals('Info', frozen.severity);
            System.assertEquals(1, frozen.detailRows.size());
            System.assertEquals(actualUser.Name, frozen.detailRows[0].title);
            System.assertEquals(actualUser.Username, frozen.detailRows[0].detail);
            if (userStatusLockFieldName() != null) {
                SecurityLivePostureService.LivePostureCard locked = findCard(response, 'live.users.locked_now');
                System.assertEquals(true, locked.isAvailable);
                System.assertEquals('1', locked.displayValue);
                System.assertEquals(actualUser.Name, locked.detailRows[0].title);
            }

            SecurityLivePostureService.testUserLoginRows = new List<SObject>{
                buildUserLoginRow(null, true, true)
            };
            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 0;
            SecurityLivePostureService.testUserStatusUserRows = new List<User>{ null };
            Integer queriesBefore = Limits.getQueries();
            System.assertEquals(1, SecurityLivePostureService.getUserStatusSnapshots().size());
            System.assertEquals(queriesBefore, Limits.getQueries());
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void userLoginRealQueryBeforeCharacterisation() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testUserStatusSnapshots = null;
            SecurityLivePostureService.testUserLoginRows = null;
            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 50000;
            SecurityLivePostureService.testUserStatusUserRows = null;
            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 50000;

            Integer queriesBefore = Limits.getQueries();
            try {
                List<SecurityLivePostureService.UserStatusSnapshot> snapshots =
                    SecurityLivePostureService.getUserStatusSnapshots();
                System.assertNotEquals(null, snapshots);
            } catch (Exception ex) {
                System.assertEquals(
                    'UserLogin source exceeded safe query capacity.',
                    ex.getMessage(),
                    'Unexpected failure while acquiring real UserLogin rows.'
                );
            }
            System.assert(
                Limits.getQueries() > queriesBefore,
                'The real UserLogin query should execute.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void userStatusEnrichmentRequiresCurrentCapacityAndExactIds() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows, SecurityLivePostureService.getUserStatusUserRemainingRows());
            Id userId = UserInfo.getUserId();
            User actualUser = [SELECT Id, Name, Username FROM User WHERE Id = :userId WITH USER_MODE];
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getUserStatusUserRemainingRows()
                );
            }
            Set<Id> requested = new Set<Id>{ userId };
            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertUserStatusUsersRejected(requested, 'source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());
            System.assertEquals(0, SecurityLivePostureService.getUserStatusUsersById(new Set<Id>()).size());
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testUserStatusUserRows = new List<User>{ actualUser };
            System.assertEquals(actualUser.Name, SecurityLivePostureService.getUserStatusUsersById(requested).get(userId).Name);
            SecurityLivePostureService.testUserStatusUserRows = new List<User>();
            assertUserStatusUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testUserStatusUserRows = new List<User>{ new User(Id = createSyntheticUserId(951)) };
            assertUserStatusUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testUserStatusUserRows = new List<User>{ actualUser, actualUser };
            assertUserStatusUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testUserStatusUserRows = new List<User>{ new User() };
            assertUserStatusUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testUserStatusUserRows = new List<User>{ null };
            assertUserStatusUsersRejected(requested, 'source is incomplete');
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void userStatusEnrichmentFailureClosesBothCards() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testUserStatusSnapshots = null;
            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 2;
            SecurityLivePostureService.testUserLoginRows = new List<SObject>{
                buildUserLoginRow(UserInfo.getUserId(), true, true)
            };
            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertUserStatusSnapshotsRejected('user source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());
            assertUserStatusUnavailable(SecurityLivePostureService.getLivePosture());

            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testUserStatusUserRows = new List<User>();
            assertUserStatusUnavailable(SecurityLivePostureService.getLivePosture());
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void absentOptionalLockFieldKeepsFrozenAvailable() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testUserStatusSnapshots = null;
            SecurityLivePostureService.testLockedUserSurfaceAvailableOverride = null;
            SecurityLivePostureService.testUserStatusLockFieldUnavailable = true;
            SecurityLivePostureService.testUserLoginRemainingRowsOverride = 2;
            Id userId = UserInfo.getUserId();
            SecurityLivePostureService.testUserLoginRows = new List<SObject>{
                buildUserLoginRow(userId, true, true)
            };
            SecurityLivePostureService.testUserStatusUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testUserStatusUserRows = new List<User>{
                new User(Id = userId, Username = 'frozen.actor@example.test')
            };
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            System.assertEquals(true, findCard(response, 'live.users.frozen_now').isAvailable);
            System.assertEquals('1', findCard(response, 'live.users.frozen_now').displayValue);
            System.assertEquals(false, findCard(response, 'live.users.locked_now').isAvailable);
            System.assert(response.warnings.contains('Locked user posture is not safely exposed in this Salesforce API surface.'));
            System.assert(!response.warnings.contains('Live user status posture is temporarily unavailable.'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void loginHistoryHeadroomBoundariesAndReset() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows, SecurityLivePostureService.getLoginHistoryRemainingRows());
            Id currentUserId = UserInfo.getUserId();
            List<User> currentUsers = [
                SELECT Id FROM User WHERE Id = :currentUserId WITH USER_MODE
            ];
            System.assertEquals(1, currentUsers.size());
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                SecurityLivePostureService.testLoginHistoryRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getLoginHistoryRemainingRows()
                );
            }

            SecurityLivePostureService.testLoginHistoryRemainingRowsOverride = 0;
            SecurityLivePostureService.testLoginHistoryRows = new List<LoginHistory>();
            Integer queriesBefore = Limits.getQueries();
            assertLoginSnapshotsRejected('source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testLoginHistoryRemainingRowsOverride = 1;
            System.assertEquals(0, SecurityLivePostureService.getLoginSnapshots().size());
            SecurityLivePostureService.testLoginHistoryRows = new List<LoginHistory>{ null, null };
            assertLoginSnapshotsRejected('exceeded safe query capacity');
            System.assertEquals(queriesBefore, Limits.getQueries());

            seedEmptyOverrides();
            SecurityLivePostureService.testLoginSnapshots = null;
            SecurityLivePostureService.testLoginHistoryRemainingRowsOverride = 0;
            assertLoginUnavailable(SecurityLivePostureService.getLivePosture());
            SecurityLivePostureService.testLoginSnapshots = new List<SecurityLivePostureService.LoginSnapshot>();
            System.assertEquals(0, SecurityLivePostureService.getLoginSnapshots().size());

            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(null, SecurityLivePostureService.testLoginHistoryRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testLoginHistoryRows);
            System.assertEquals(null, SecurityLivePostureService.testLoginUserRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testLoginUserRows);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void loginHistoryProbeRejectsBeforeUserEnrichmentAndSnapshots() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            for (Integer remainingRows : new List<Integer>{ 1, 2, 49999, 50000 }) {
                Integer payloadLimit = Math.min(50000, Math.max(0, remainingRows - 1));
                System.assert(payloadLimit <= 49999);
                System.assert(payloadLimit + 1 <= remainingRows);
            }
            SecurityLivePostureService.testLoginHistoryRemainingRowsOverride = 2;
            SecurityLivePostureService.testLoginHistoryRows = new List<LoginHistory>{
                buildLoginHistoryRow(UserInfo.getUserId(), System.now().addHours(-1), 'Failed'),
                null,
                null
            };
            SecurityLivePostureService.testLoginUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertLoginSnapshotsRejected('exceeded safe query capacity');
            System.assertEquals(queriesBefore, Limits.getQueries());
            // The null probe row would fail if enrichment or snapshot construction ran.

            seedEmptyOverrides();
            SecurityLivePostureService.testLoginSnapshots = null;
            SecurityLivePostureService.testLoginHistoryRemainingRowsOverride = 2;
            SecurityLivePostureService.testLoginHistoryRows = new List<LoginHistory>{
                buildLoginHistoryRow(null, System.now().addHours(-1), 'Failed'),
                null
            };
            assertLoginUnavailable(SecurityLivePostureService.getLivePosture());
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void completeLoginHistoryPreservesCardAndSkipsAbsentUsers() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testLoginSnapshots = null;
            SecurityLivePostureService.testLoginHistoryRemainingRowsOverride = 3;
            SecurityLivePostureService.testLoginUserRemainingRowsOverride = 0;
            SecurityLivePostureService.testLoginUserRows = new List<User>{ null };
            SecurityLivePostureService.testLoginHistoryRows = new List<LoginHistory>{
                buildLoginHistoryRow(null, System.now().addHours(-1), 'Failed'),
                buildLoginHistoryRow(null, System.now().addHours(-2), 'Success')
            };
            Integer queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            System.assertEquals(queriesBefore, Limits.getQueries());
            SecurityLivePostureService.LivePostureCard card = findCard(response, 'live.logins.failed_24h');
            System.assertEquals(true, card.isAvailable);
            System.assertEquals('1', card.displayValue);
            System.assertEquals(Decimal.valueOf(1), card.countValue);
            System.assertEquals('Medium', card.severity);
            System.assertEquals(true, card.isClickable);
            System.assertEquals(true, card.supportsDetail);
            System.assertEquals(1, card.detailRows.size());
            System.assertEquals('Failed login', card.detailRows[0].title);
            System.assertEquals('LoginHistory', card.detailRows[0].source);
            System.assertEquals('Failed', card.detailRows[0].status);
            System.assertEquals(false, response.warnings.contains('Live login posture is temporarily unavailable.'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void loginUserEnrichmentRequiresCurrentCapacityAndExactIds() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows, SecurityLivePostureService.getLoginUserRemainingRows());
            Id userId = UserInfo.getUserId();
            User actualUser = [SELECT Id, Username FROM User WHERE Id = :userId WITH USER_MODE];
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                SecurityLivePostureService.testLoginUserRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getLoginUserRemainingRows()
                );
            }
            Set<Id> requested = new Set<Id>{ userId };
            SecurityLivePostureService.testLoginUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertLoginUsersRejected(requested, 'source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());
            System.assertEquals(0, SecurityLivePostureService.getLoginUsersById(new Set<Id>()).size());
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testLoginUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testLoginUserRows = new List<User>{ actualUser };
            System.assertEquals(actualUser.Username, SecurityLivePostureService.getLoginUsersById(requested).get(userId).Username);
            SecurityLivePostureService.testLoginUserRows = new List<User>();
            assertLoginUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testLoginUserRows = new List<User>{ new User(Id = createSyntheticUserId(950)) };
            assertLoginUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testLoginUserRows = new List<User>{ actualUser, actualUser };
            assertLoginUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testLoginUserRows = new List<User>{ new User() };
            assertLoginUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testLoginUserRows = new List<User>{ null };
            assertLoginUsersRejected(requested, 'source is incomplete');
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void loginUserFailureClosesCardAndCompleteUsernameIsShown() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testLoginSnapshots = null;
            Id userId = UserInfo.getUserId();
            SecurityLivePostureService.testLoginHistoryRows = new List<LoginHistory>{
                buildLoginHistoryRow(userId, System.now().addHours(-1), 'Failed')
            };
            SecurityLivePostureService.testLoginHistoryRemainingRowsOverride = 2;
            SecurityLivePostureService.testLoginUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertLoginSnapshotsRejected('user source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());
            assertLoginUnavailable(SecurityLivePostureService.getLivePosture());

            SecurityLivePostureService.testLoginUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testLoginUserRows = new List<User>();
            assertLoginUnavailable(SecurityLivePostureService.getLivePosture());
            SecurityLivePostureService.testLoginUserRows = new List<User>{
                new User(Id = userId, Username = 'login.actor@example.test')
            };
            SecurityLivePostureService.LoginSnapshot snapshot = SecurityLivePostureService.getLoginSnapshots()[0];
            System.assertEquals('login.actor@example.test', snapshot.username);
            SecurityLivePostureService.LivePostureCard card = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.logins.failed_24h'
            );
            System.assertEquals(true, card.isAvailable);
            System.assertEquals('login.actor@example.test', card.detailRows[0].title);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditHeadroomBoundariesAndReset() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows, SecurityLivePostureService.getSetupAuditRemainingRows());
            Id currentUserId = UserInfo.getUserId();
            List<User> currentUsers = [
                SELECT Id FROM User WHERE Id = :currentUserId WITH USER_MODE
            ];
            System.assertEquals(1, currentUsers.size());
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                SecurityLivePostureService.testSetupAuditRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getSetupAuditRemainingRows()
                );
            }

            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 0;
            SecurityLivePostureService.testSetupAuditRows = new List<SObject>();
            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertSetupAuditRejected('source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 1;
            SObject oneSafeRow = buildSetupAuditRow(
                System.now().addHours(-1),
                'Viewed Setup Page',
                'General setup navigation',
                'Setup',
                null
            );
            SecurityLivePostureService.testSetupAuditRows = new List<SObject>{
                oneSafeRow
            };
            System.assertEquals(1, SecurityLivePostureService.getAuditSnapshots().size());
            SecurityLivePostureService.testSetupAuditRows = new List<SObject>{
                oneSafeRow,
                oneSafeRow
            };
            System.assertEquals(
                1,
                SecurityLivePostureService.getAuditSnapshots().size(),
                'The one-row safe query headroom is used without an extra probe row.'
            );

            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 0;
            SecurityLivePostureService.testSetupAuditRows = new List<SObject>();
            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 0;
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            assertSetupAuditUnavailable(response);

            SecurityLivePostureService.testAuditSnapshots = new List<SecurityLivePostureService.AuditSnapshot>();
            System.assertEquals(
                0,
                SecurityLivePostureService.getAuditSnapshots().size(),
                'The existing snapshot override retains precedence during tests.'
            );

            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(null, SecurityLivePostureService.testSetupAuditRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testSetupAuditRows);
            System.assertEquals(null, SecurityLivePostureService.testSetupAuditSourcePopulationOverride);
            System.assertEquals(null, SecurityLivePostureService.testSetupAuditCountFailure);
            System.assertEquals(null, SecurityLivePostureService.testCreatedByUserRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testCreatedByUserRows);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditThousandRowWindowRequiresACompleteProbe() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            for (Integer remainingRows : new List<Integer>{ 0, 1, 400, 1000, 1001, 2000, 50000 }) {
                Integer probeLimit = Math.min(1001, Math.max(0, remainingRows));
                System.assert(probeLimit <= 1001);
                System.assert(probeLimit <= remainingRows);
            }
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 1001;
            SObject sensitiveRow = buildSetupAuditRow(
                System.now().addHours(-1),
                'Updated Permission Set',
                'Changed access',
                'Security',
                null
            );
            List<SObject> thousandRows = buildRepeatedAuditRows(1000, sensitiveRow);
            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 1000;
            SecurityLivePostureService.testSetupAuditRows = thousandRows;
            SecurityLivePostureService.LivePostureCard completeCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals(true, completeCard.isAvailable);
            System.assertEquals('Ready', completeCard.status);
            System.assertEquals('1000', completeCard.displayValue);
            System.assertEquals(null, completeCard.warning);
            System.assertEquals(100, completeCard.detailRows.size());
            System.assert(
                completeCard.detailMessage.contains('first 100 safe rows')
            );
            System.assert(
                !completeCard.detailMessage.contains('Bounded evidence'),
                'Complete Setup Audit evidence must not gain a bounded warning.'
            );

            List<SObject> overflowingRows = buildRepeatedAuditRows(1000, sensitiveRow);
            overflowingRows.add(
                buildSetupAuditRow(
                    System.now().addHours(-2),
                    'Updated Permission Set',
                    'Oldest changed access',
                    'Security',
                    null
                )
            );
            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 2046;
            SecurityLivePostureService.testSetupAuditRows = overflowingRows;
            SecurityLivePostureService.LivePostureCard incompleteCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals(true, incompleteCard.isAvailable);
            System.assertEquals('Ready', incompleteCard.status);
            System.assertEquals(Decimal.valueOf('1000'), incompleteCard.countValue);
            System.assertEquals('1000+', incompleteCard.displayValue);
            System.assertEquals('High', incompleteCard.severity);
            System.assertEquals(true, incompleteCard.isClickable);
            System.assertEquals(true, incompleteCard.supportsDetail);
            System.assert(incompleteCard.warning.contains('1000 of 2046'));
            System.assert(incompleteCard.warning.contains('lower bound'));
            System.assert(incompleteCard.warning.contains('may be understated'));
            System.assertEquals(100, incompleteCard.detailRows.size());
            System.assertEquals('Changed access', incompleteCard.detailRows[0].detail);
            System.assert(
                incompleteCard.detailMessage.contains(
                    'Bounded evidence: 1000 of 2046 Setup Audit Trail entries in the last 24 hours were evaluated'
                ),
                'The detail message must preserve the evaluated and source populations.'
            );
            System.assert(
                incompleteCard.detailMessage.contains('lower bound and may be understated')
            );
            System.assert(
                incompleteCard.detailMessage.contains('Showing the first 100 safe rows'),
                'The detail message must preserve the retained-row cap.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditHeadroomLimitedPopulationUsesAllSafeRowsAndSharedCutoff() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 400;
            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 450;
            SecurityLivePostureService.testCreatedByUserRemainingRowsOverride = 0;
            SObject sensitiveRow = buildSetupAuditRow(
                System.now().addHours(-1),
                'Updated Permission Set',
                'Last safe row changed access',
                'Security',
                null
            );
            SObject harmlessRow = buildSetupAuditRow(
                System.now().addHours(-1),
                'Viewed Setup Page',
                'General setup navigation',
                'Setup',
                null
            );
            List<SObject> rows = buildRepeatedAuditRows(399, harmlessRow);
            rows.add(sensitiveRow);
            SecurityLivePostureService.testSetupAuditRows = rows;

            SecurityLivePostureService.LivePostureCard card = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals(true, card.isAvailable);
            System.assertEquals('Ready', card.status);
            System.assertEquals(Decimal.valueOf('1'), card.countValue);
            System.assertEquals('1+', card.displayValue);
            System.assertEquals('High', card.severity);
            System.assertEquals(true, card.isClickable);
            System.assertEquals(true, card.supportsDetail);
            System.assertEquals(1, card.detailRows.size());
            System.assertEquals('Last safe row changed access', card.detailRows[0].detail);
            System.assert(card.warning.contains('400 of 450'));
            System.assert(card.warning.contains('400'));
            System.assert(!card.warning.contains('1000'));
            System.assertEquals(4, SecurityLivePostureService.testSetupAuditCutoffs.size());
            Datetime sharedCutoff = SecurityLivePostureService.testSetupAuditCutoffs[0];
            for (Datetime observedCutoff : SecurityLivePostureService.testSetupAuditCutoffs) {
                System.assertEquals(sharedCutoff, observedCutoff);
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditHeadroomBelowProbeCapacityCanStillBeComplete() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 400;
            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 399;
            SObject sensitiveRow = buildSetupAuditRow(
                System.now().addHours(-1),
                'Updated Permission Set',
                'Changed access',
                'Security',
                null
            );
            SecurityLivePostureService.testSetupAuditRows = buildRepeatedAuditRows(
                399,
                sensitiveRow
            );

            SecurityLivePostureService.LivePostureCard card = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals(true, card.isAvailable);
            System.assertEquals('Ready', card.status);
            System.assertEquals('399', card.displayValue);
            System.assertEquals(null, card.warning);
            System.assertEquals(true, card.isClickable);
            System.assertEquals(true, card.supportsDetail);

            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 400;
            SecurityLivePostureService.LivePostureCard populationContradictionCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals('399+', populationContradictionCard.displayValue);
            System.assert(populationContradictionCard.warning.contains('399 of 400'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditIncompleteZeroDoesNotClaimAbsence() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 1001;
            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 1001;
            SObject harmlessRow = buildSetupAuditRow(
                System.now().addHours(-1),
                'Viewed Setup Page',
                'General setup navigation',
                'Setup',
                null
            );
            SecurityLivePostureService.testSetupAuditRows = buildRepeatedAuditRows(
                1001,
                harmlessRow
            );

            SecurityLivePostureService.LivePostureCard card = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals(true, card.isAvailable);
            System.assertEquals('Ready', card.status);
            System.assertEquals(Decimal.valueOf('0'), card.countValue);
            System.assertEquals('0+', card.displayValue);
            System.assertEquals('Info', card.severity);
            System.assertEquals(false, card.isClickable);
            System.assertEquals(false, card.supportsDetail);
            System.assert(card.summary.contains('zero sensitive Setup changes'));
            System.assert(card.summary.contains('full population was not evaluated'));
            System.assert(card.summary.contains('absence is not established'));
            System.assert(!card.summary.contains('No sensitive Setup changes'));
            System.assert(card.warning.contains('1000 of 1001'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditCountFailureIsNonFatalAndBucketFillIsIncomplete() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 1001;
            SecurityLivePostureService.testSetupAuditCountFailure = true;
            SObject sensitiveRow = buildSetupAuditRow(
                System.now().addHours(-1),
                'Updated Permission Set',
                'Changed access',
                'Security',
                null
            );
            SecurityLivePostureService.testSetupAuditRows = buildRepeatedAuditRows(
                1001,
                sensitiveRow
            );

            SecurityLivePostureService.LivePostureCard card = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals(true, card.isAvailable);
            System.assertEquals('Ready', card.status);
            System.assertEquals('1000+', card.displayValue);
            System.assertEquals(true, card.isClickable);
            System.assertEquals(true, card.supportsDetail);
            System.assert(card.warning.contains('the 1000 most recent'));
            System.assert(card.warning.contains('more entries exist'));
            System.assert(card.warning.contains('The total was not determined'));
            System.assert(!card.warning.contains('of 1001'));
            System.assert(
                card.detailMessage.contains('The total was not determined'),
                'Unknown source population must remain disclosed in the detail message.'
            );
            System.assert(
                card.detailMessage.contains('Showing the first 100 safe rows'),
                'The detail message must retain the row cap alongside unknown provenance.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditCountZeroDoesNotSkipDetailAcquisition() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 2;
            SecurityLivePostureService.testSetupAuditSourcePopulationOverride = 0;
            SecurityLivePostureService.testSetupAuditRows = new List<SObject>{
                buildSetupAuditRow(
                    System.now().addHours(-1),
                    'Viewed Setup Page',
                    'General setup navigation',
                    'Setup',
                    null
                )
            };

            System.assertEquals(1, SecurityLivePostureService.getAuditSnapshots().size());
            System.assertEquals(true, SecurityLivePostureService.testSetupAuditDetailQueryAttempted);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditCompleteSmallSourcePreservesCardAndSkipsAbsentActors() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 3;
            SecurityLivePostureService.testCreatedByUserRemainingRowsOverride = 0;
            SecurityLivePostureService.testCreatedByUserRows = new List<User>{ null };
            SecurityLivePostureService.testSetupAuditRows = new List<SObject>{
                buildSetupAuditRow(System.now().addHours(-1), 'Updated Permission Set', 'Changed access', 'Security', null),
                buildSetupAuditRow(System.now().addHours(-2), 'Viewed Setup Page', 'General navigation', 'Setup', null)
            };
            Integer queriesBefore = Limits.getQueries();
            List<SecurityLivePostureService.AuditSnapshot> snapshots = SecurityLivePostureService.getAuditSnapshots();
            System.assertEquals(2, snapshots.size());
            System.assertEquals(queriesBefore, Limits.getQueries());
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard card = findCard(response, 'live.setup.sensitive_changes_24h');
            System.assertEquals(true, card.isAvailable);
            System.assertEquals('Ready', card.status);
            System.assertEquals('1', card.displayValue);
            System.assertEquals(null, card.warning);
            System.assertEquals('High', card.severity);
            System.assertEquals(true, card.isClickable);
            System.assertEquals(true, card.supportsDetail);
            System.assertEquals(1, card.detailRows.size());
            System.assertEquals('Updated Permission Set', card.detailRows[0].title);
            System.assertEquals('Security critical', card.detailRows[0].status);
            System.assertEquals(false, response.warnings.contains('Live Setup Audit Trail posture is temporarily unavailable.'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditTrailRealQueryBeforeCharacterisation() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            SecurityLivePostureService.testSetupAuditRows = null;
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 50000;
            SecurityLivePostureService.testCreatedByUserRows = null;
            SecurityLivePostureService.testCreatedByUserRemainingRowsOverride = 50000;

            Integer queriesBefore = Limits.getQueries();
            List<SecurityLivePostureService.AuditSnapshot> snapshots =
                SecurityLivePostureService.getAuditSnapshots();
            System.assertNotEquals(null, snapshots);
            System.assert(snapshots.size() <= 1000);
            System.assert(
                Limits.getQueries() > queriesBefore,
                'The real SetupAuditTrail count and detail queries should execute.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void createdByUsersRequireExactCapacityAndCompleteIds() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows, SecurityLivePostureService.getCreatedByUserRemainingRows());
            Id currentUserId = UserInfo.getUserId();
            List<User> currentUsers = [
                SELECT Id FROM User WHERE Id = :currentUserId WITH USER_MODE
            ];
            System.assertEquals(1, currentUsers.size());
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                SecurityLivePostureService.testCreatedByUserRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getCreatedByUserRemainingRows()
                );
            }
            Set<Id> requested = new Set<Id>{ currentUserId };
            SecurityLivePostureService.testCreatedByUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertCreatedByUsersRejected(requested, 'source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());
            System.assertEquals(0, SecurityLivePostureService.getCreatedByUsersById(new Set<Id>()).size());
            System.assertEquals(queriesBefore, Limits.getQueries());

            SecurityLivePostureService.testCreatedByUserRemainingRowsOverride = 1;
            User actor = [
                SELECT Id, Name, Username FROM User WHERE Id = :currentUserId WITH USER_MODE
            ];
            SecurityLivePostureService.testCreatedByUserRows = new List<User>{ actor };
            System.assertEquals(actor.Name, SecurityLivePostureService.getCreatedByUsersById(requested).get(currentUserId).Name);
            SecurityLivePostureService.testCreatedByUserRows = new List<User>();
            assertCreatedByUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testCreatedByUserRows = new List<User>{ new User(Id = createSyntheticUserId(900)) };
            assertCreatedByUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testCreatedByUserRows = new List<User>{ actor, actor };
            assertCreatedByUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testCreatedByUserRows = new List<User>{ new User() };
            assertCreatedByUsersRejected(requested, 'source is incomplete');
            SecurityLivePostureService.testCreatedByUserRows = new List<User>{ null };
            assertCreatedByUsersRejected(requested, 'source is incomplete');
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void setupAuditActorFailureIsUnavailableAndCompleteActorIsShown() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = null;
            Id actorId = UserInfo.getUserId();
            SecurityLivePostureService.testSetupAuditRows = new List<SObject>{
                buildSetupAuditRow(System.now().addHours(-1), 'Updated Permission Set', 'Changed access', 'Security', actorId)
            };
            SecurityLivePostureService.testSetupAuditRemainingRowsOverride = 2;
            SecurityLivePostureService.testCreatedByUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertSetupAuditRejected('actor source is unavailable');
            System.assertEquals(queriesBefore, Limits.getQueries());
            assertSetupAuditUnavailable(SecurityLivePostureService.getLivePosture());

            SecurityLivePostureService.testCreatedByUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testCreatedByUserRows = new List<User>();
            assertSetupAuditUnavailable(SecurityLivePostureService.getLivePosture());

            SecurityLivePostureService.testCreatedByUserRows = [
                SELECT Id, Name, Username FROM User WHERE Id = :actorId WITH USER_MODE
            ];
            SecurityLivePostureService.AuditSnapshot snapshot = SecurityLivePostureService.getAuditSnapshots()[0];
            System.assertEquals(SecurityLivePostureService.testCreatedByUserRows[0].Name, snapshot.createdByName);
            System.assertEquals(SecurityLivePostureService.testCreatedByUserRows[0].Username, snapshot.createdByUsername);
            SecurityLivePostureService.LivePostureCard card = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals(true, card.isAvailable);
            System.assertEquals(snapshot.createdByName, card.detailRows[0].source);

            SecurityLivePostureService.testCreatedByUserRows = new List<User>{
                new User(Id = actorId, Username = 'audit.actor@example.test')
            };
            card = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.setup.sensitive_changes_24h'
            );
            System.assertEquals('audit.actor@example.test', card.detailRows[0].source);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void licenceSourcesRecalculateAndBoundLiveHeadroom() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer beforeRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(
                beforeRows,
                SecurityLivePostureService.getLicenceRemainingRows(null)
            );
            Id currentUserId = UserInfo.getUserId();
            List<User> currentUser = [
                SELECT Id FROM User WHERE Id = :currentUserId WITH USER_MODE
            ];
            System.assertEquals(1, currentUser.size());
            Integer afterRows = Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(beforeRows - 1, afterRows);
            for (Integer overrideRows : new List<Integer>{ -1, 0, 1, 50000, 50001 }) {
                System.assertEquals(
                    Math.min(afterRows, Math.max(0, overrideRows)),
                    SecurityLivePostureService.getLicenceRemainingRows(overrideRows),
                    'A test override cannot increase current live headroom.'
                );
            }
            for (String source : licenceSources()) {
                setLicenceRemainingRows(source, 0);
                Integer queriesBefore = Limits.getQueries();
                assertLicenceSourceRejected(source, 'is unavailable');
                System.assertEquals(
                    queriesBefore,
                    Limits.getQueries(),
                    source + ' must fail before SOQL at zero headroom.'
                );
                setLicenceRemainingRows(source, 1);
                setLicenceRows(source, new List<SObject>());
                System.assertEquals(
                    0,
                    queryLicenceSource(source).size(),
                    source + ' must accept a complete empty population.'
                );
                setLicenceRows(source, new List<SObject>{ null });
                assertLicenceSourceRejected(source, 'exceeded safe query capacity');
                setLicenceRows(source, new List<SObject>{ null, null });
                setLicenceRemainingRows(source, 2);
                assertLicenceSourceRejected(source, 'exceeded safe query capacity');
                setLicenceRemainingRows(source, 0);
                setLicenceRows(source, null);
            }
            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(null, SecurityLivePostureService.testUserLicenceRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testUserLicenceRows);
            System.assertEquals(null, SecurityLivePostureService.testPermissionSetLicenceRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testPermissionSetLicenceRows);
            System.assertEquals(null, SecurityLivePostureService.testPackageLicenceRemainingRowsOverride);
            System.assertEquals(null, SecurityLivePostureService.testPackageLicenceRows);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void licenceSourceFailureIsIsolatedAndWarningIsPreserved() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testLicenceSnapshots = null;
            SecurityLivePostureService.testUserLicenceRemainingRowsOverride = 1;
            SecurityLivePostureService.testUserLicenceRows = new List<SObject>{ null };
            SecurityLivePostureService.testPermissionSetLicenceRemainingRowsOverride = 2;
            SecurityLivePostureService.testPermissionSetLicenceRows = new List<SObject>{
                buildLicenceRow('PermissionSetLicense', 'MasterLabel', 'Low Pool')
            };
            SecurityLivePostureService.testPackageLicenceRemainingRowsOverride = 1;
            SecurityLivePostureService.testPackageLicenceRows = new List<SObject>();

            List<SecurityLivePostureService.LicenceCapacitySnapshot> snapshots = SecurityLivePostureService.getLicenceCapacitySnapshots();
            Boolean packageSourcePresent = Schema.getGlobalDescribe().containsKey(
                'PackageLicense'
            );
            System.assertEquals(2, snapshots.size());
            System.assertEquals(null, snapshots[0]);
            System.assertEquals('Permission Set License', snapshots[1].sourceType);
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                '1',
                findCard(response, 'live.licences.pressure_now').displayValue
            );
            System.assert(
                response.warnings.contains(
                    'Some licence sources were not safely available and were excluded from this live summary.'
                )
            );

            // Simulate an earlier probe leaving no rows for both later sources.
            SecurityLivePostureService.testPermissionSetLicenceRemainingRowsOverride = 0;
            SecurityLivePostureService.testPermissionSetLicenceRows = null;
            SecurityLivePostureService.testPackageLicenceRemainingRowsOverride = 0;
            SecurityLivePostureService.testPackageLicenceRows = null;
            Integer queriesBefore = Limits.getQueries();
            snapshots = SecurityLivePostureService.getLicenceCapacitySnapshots();
            System.assertEquals(queriesBefore, Limits.getQueries());
            System.assertEquals(packageSourcePresent ? 3 : 2, snapshots.size());
            System.assertEquals(null, snapshots[0]);
            System.assertEquals(null, snapshots[1]);
            if (packageSourcePresent) {
                System.assertEquals(null, snapshots[2]);
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void completeSmallLicenceSourcesKeepPressureOutput() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testLicenceSnapshots = null;
            SecurityLivePostureService.testUserLicenceRemainingRowsOverride = 2;
            SecurityLivePostureService.testUserLicenceRows = new List<SObject>{
                buildLicenceRow('UserLicense', 'Name', 'User Pool')
            };
            SecurityLivePostureService.testPermissionSetLicenceRemainingRowsOverride = 1;
            SecurityLivePostureService.testPermissionSetLicenceRows = new List<SObject>();
            SecurityLivePostureService.testPackageLicenceRemainingRowsOverride = 1;
            SecurityLivePostureService.testPackageLicenceRows = new List<SObject>();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard card = findCard(
                response,
                'live.licences.pressure_now'
            );
            System.assertEquals('1', card.displayValue);
            System.assertEquals(1, card.detailRows.size());
            System.assertEquals(null, card.warning);
            System.assertEquals('Ready', response.status);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sharedActiveUserHeadroomUsesCurrentRowsAndResets() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer initialRows =
                Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(
                initialRows,
                SecurityLivePostureService.getActiveUserRemainingRows()
            );
            SecurityLivePostureService.LivePostureRequestContext context = new SecurityLivePostureService.LivePostureRequestContext();
            Id currentUserId = UserInfo.getUserId();
            List<User> users = [
                SELECT Id
                FROM User
                WHERE Id = :currentUserId
                WITH USER_MODE
            ];
            System.assertEquals(1, users.size());
            System.assertEquals(
                initialRows - 1,
                SecurityLivePostureService.getActiveUserRemainingRows()
            );

            for (
                Integer rows : new List<Integer>{ -1, 0, 1, 2, 50000, 50001 }
            ) {
                SecurityLivePostureService.testActiveUserRemainingRowsOverride = rows;
                System.assertEquals(
                    Math.min(initialRows - 1, Math.max(0, rows)),
                    SecurityLivePostureService.getActiveUserRemainingRows(),
                    'The override must never increase current live headroom.'
                );
            }

            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            assertSharedActiveUserUnavailable(context);
            System.assertEquals(
                0,
                Limits.getQueries() - queriesBefore,
                'Capacity must be checked at acquisition, not context construction.'
            );

            SecurityLivePostureService.testActiveUserRows = users;
            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(
                null,
                SecurityLivePostureService.testActiveUserRemainingRowsOverride
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testActiveUserRows
            );
            System.assertEquals(
                initialRows - 1,
                SecurityLivePostureService.getActiveUserRemainingRows()
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sharedActiveUserFailureIsMemoisedOnlyWithinRequest() {
        try {
            for (Integer remainingRows : new List<Integer>{ 0, 1, 2 }) {
                SecurityLivePostureService.resetTestOverrides();
                SecurityLivePostureService.testActiveUserRemainingRowsOverride = remainingRows;
                // Zero headroom exercises query avoidance with the real SOQL path enabled.
                SecurityLivePostureService.testActiveUserRows = remainingRows ==
                    0
                    ? null
                    : new List<User>{ new User(), new User(), new User() };
                SecurityLivePostureService.LivePostureRequestContext context = new SecurityLivePostureService.LivePostureRequestContext();
                Integer queriesBefore = Limits.getQueries();
                assertSharedActiveUserUnavailable(context);

                SecurityLivePostureService.testActiveUserRemainingRowsOverride = null;
                SecurityLivePostureService.testActiveUserRows = null;
                assertSharedActiveUserUnavailable(context);
                System.assertEquals(
                    0,
                    Limits.getQueries() - queriesBefore,
                    'The second consumer must not retry SOQL after zero capacity or truncation.'
                );

                SecurityLivePostureService.testActiveUserRows = new List<User>();
                SecurityLivePostureService.LivePostureRequestContext nextRequest = new SecurityLivePostureService.LivePostureRequestContext();
                System.assertEquals(
                    0,
                    nextRequest.getActiveUsers().size(),
                    'A failed context must not poison a later request.'
                );
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sharedActiveUserOneRowEmptyPopulationIsComplete() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testActiveUserRows = new List<User>();
            Integer queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
            System.assertEquals('Ready', response.status);
            for (
                String key : new List<String>{
                    'live.api.api_enabled_users_now',
                    'live.identity.high_risk_permission_users_now'
                }
            ) {
                assertCardsEquivalent(
                    findCard(baseline, key),
                    findCard(response, key),
                    'A complete empty population must preserve ' + key
                );
                System.assertEquals('0', findCard(response, key).displayValue);
            }
            SecurityLivePostureService.LivePostureRequestContext context = new SecurityLivePostureService.LivePostureRequestContext();
            System.assertEquals(0, context.getActiveUsers().size());
            SecurityLivePostureService.testActiveUserRows = new List<User>{
                new User()
            };
            System.assertEquals(
                0,
                context.getActiveUsers().size(),
                'A successful empty acquisition must also be memoised.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sharedActiveUserOneRowRealQueryIsBounded() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 1;
            SecurityLivePostureService.LivePostureRequestContext context = new SecurityLivePostureService.LivePostureRequestContext();
            Integer queriesBefore = Limits.getQueries();
            Integer rowsBefore = Limits.getQueryRows();
            List<User> users;
            String failure;
            try {
                users = context.getActiveUsers();
            } catch (Exception ex) {
                failure = ex.getMessage();
            }
            Integer rowsUsed = Limits.getQueryRows() - rowsBefore;
            System.assertEquals(1, Limits.getQueries() - queriesBefore);
            System.assert(
                rowsUsed <= 1,
                'The real query must use the one-row probe limit.'
            );
            if (rowsUsed == 0) {
                System.assertEquals(null, failure);
                System.assertEquals(0, users.size());
            } else {
                System.assertEquals(
                    'Active user source is unavailable.',
                    failure
                );
                System.assertEquals(null, users);
                assertSharedActiveUserUnavailable(context);
                System.assertEquals(1, Limits.getQueries() - queriesBefore);
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sharedActiveUserFailuresCloseBothCardsAndPreserveOthers() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            for (Integer remainingRows : new List<Integer>{ 0, 1, 2 }) {
                seedEmptyOverrides();
                SecurityLivePostureService.testApiAccessSnapshots = null;
                SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
                SecurityLivePostureService.testActiveUserRemainingRowsOverride = remainingRows;
                SecurityLivePostureService.testActiveUserRows = remainingRows ==
                    0
                    ? null
                    : (remainingRows == 1
                          ? new List<User>{ new User() }
                          : new List<User>{
                                new User(),
                                new User(),
                                new User()
                            });
                Integer queriesBefore = Limits.getQueries();
                SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
                System.assertEquals(0, Limits.getQueries() - queriesBefore);
                assertSharedActiveUserCardsUnavailable(response);
                for (
                    SecurityLivePostureService.LivePostureCard card : baseline.cards
                ) {
                    if (
                        card.key != 'live.api.api_enabled_users_now' &&
                        card.key !=
                        'live.identity.high_risk_permission_users_now'
                    ) {
                        assertCardsEquivalent(
                            card,
                            findCard(response, card.key),
                            'Shared User failure must preserve ' + card.key
                        );
                    }
                }
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sharedActiveUserCompletePopulationPreservesBothOutputs() {
        try {
            seedEmptyOverrides();
            Id userId = createSyntheticUserId(930);
            Id profileId = createSyntheticId('00e');
            Datetime lastLogin = System.now().addDays(-1);
            SecurityLivePostureService.ApiAccessSnapshot api = buildApiAccessSnapshot(
                userId,
                'shared.user@example.test',
                'Shared User',
                'Shared Profile',
                'Standard',
                lastLogin
            );
            SecurityLivePostureService.HighRiskPermissionSnapshot highRisk = buildHighRiskPermissionSnapshot(
                userId,
                new Set<String>{ 'Manage Users' }
            );
            highRisk.name = api.name;
            highRisk.username = api.username;
            SecurityLivePostureService.testApiAccessSnapshots = new List<SecurityLivePostureService.ApiAccessSnapshot>{
                api
            };
            SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                highRisk
            };
            SecurityLivePostureService.LivePostureResponse expected = SecurityLivePostureService.getLivePosture();

            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 2;
            SecurityLivePostureService.testActiveUserRows = new List<User>{
                (User) JSON.deserialize(
                    JSON.serialize(
                        new Map<String, Object>{
                            'Id' => userId,
                            'Name' => api.name,
                            'Username' => api.username,
                            'ProfileId' => profileId,
                            'Profile' => new Map<String, Object>{
                                'Name' => api.profileName
                            },
                            'UserType' => api.userType,
                            'LastLoginDate' => lastLogin
                        }
                    ),
                    User.class
                )
            };
            System.assertEquals(
                profileId,
                SecurityLivePostureService.testActiveUserRows[0].ProfileId
            );
            SecurityLivePostureService.testApiProfileRows = new List<Profile>{
                new Profile(Id = profileId, PermissionsApiEnabled = true)
            };
            SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>();
            Profile highRiskProfile = new Profile(Id = profileId);
            for (String fieldName : getHighRiskProfileFixtureFields().values()) {
                highRiskProfile.put(fieldName, false);
            }
            highRiskProfile.PermissionsManageUsers = true;
            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{
                highRiskProfile
            };
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>();
            Integer queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
            System.assertEquals('Ready', response.status);
            System.assertEquals(expected.warnings, response.warnings);
            for (
                String key : new List<String>{
                    'live.api.api_enabled_users_now',
                    'live.identity.high_risk_permission_users_now'
                }
            ) {
                SecurityLivePostureService.LivePostureCard card = findCard(
                    response,
                    key
                );
                System.assertEquals(true, card.isAvailable);
                System.assertEquals('Ready', card.status);
                System.assertEquals(null, card.warning);
                assertCardsEquivalent(
                    findCard(expected, key),
                    card,
                    'Complete shared User evidence must preserve ' + key
                );
                System.assertEquals('1', card.displayValue);
                System.assertEquals(true, card.isClickable);
                System.assertEquals(1, card.detailRows.size());
                System.assertEquals(
                    JSON.serialize(findCard(expected, key).detailRows),
                    JSON.serialize(card.detailRows)
                );
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sharedActiveUserFailureLeavesDelegatedTailIndependent() {
        try {
            Id userId = createSyntheticUserId(931);
            seedDelegatedAdminTailOverrides(userId);
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 1;
            SecurityLivePostureService.testActiveUserRows = new List<User>{
                new User()
            };
            Integer queriesBefore = Limits.getQueries();
            Integer calloutsBefore = Limits.getCallouts();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            assertSharedActiveUserCardsUnavailable(response);
            SecurityLivePostureService.LivePostureCard delegated = findCard(
                response,
                'live.identity.delegated_admin_active_now'
            );
            System.assertEquals(true, delegated.isAvailable);
            System.assertEquals('1', delegated.displayValue);
            System.assertEquals(1, delegated.detailRows.size());
            System.assertEquals(1, Limits.getCallouts() - calloutsBefore);

            for (Integer stage : new List<Integer>{ 0, 1 }) {
                SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = stage ==
                    0
                    ? 0
                    : 1;
                SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = 0;
                SecurityLivePostureService.LivePostureResponse failedTail = SecurityLivePostureService.getLivePosture();
                assertSharedActiveUserCardsUnavailable(failedTail);
                delegated = findCard(
                    failedTail,
                    'live.identity.delegated_admin_active_now'
                );
                System.assertEquals(false, delegated.isAvailable);
                System.assertEquals('Unavailable', delegated.status);
                System.assertEquals(null, delegated.countValue);
                System.assertEquals(false, delegated.isClickable);
                System.assertEquals(0, delegated.detailRows.size());
                System.assertEquals(response.status, failedTail.status);
                System.assertEquals(response.warnings, failedTail.warnings);
            }
            System.assertEquals(3, Limits.getCallouts() - calloutsBefore);
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    private static void assertSharedActiveUserUnavailable(
        SecurityLivePostureService.LivePostureRequestContext context
    ) {
        String failure;
        try {
            context.getActiveUsers();
        } catch (Exception ex) {
            failure = ex.getMessage();
        }
        System.assertEquals('Active user source is unavailable.', failure);
    }

    private static void assertSharedActiveUserCardsUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        System.assertEquals('Partial', response.status);
        for (
            String key : new List<String>{
                'live.api.api_enabled_users_now',
                'live.identity.high_risk_permission_users_now'
            }
        ) {
            SecurityLivePostureService.LivePostureCard card = findCard(
                response,
                key
            );
            System.assertEquals(false, card.isAvailable);
            System.assertEquals('Unavailable', card.status);
            System.assertEquals('Unavailable', card.displayValue);
            System.assertEquals(null, card.countValue);
            System.assertEquals(false, card.isClickable);
            System.assertEquals(false, card.supportsDetail);
            System.assertEquals(0, card.detailRows.size());
        }
    }

    @IsTest
    static void loginHistorySourceIsReadOnce() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer queriesBefore = Limits.getQueries();

            List<SecurityLivePostureService.LoginSnapshot> snapshots = SecurityLivePostureService.getLoginSnapshots();

            Integer queriesUsed = Limits.getQueries() - queriesBefore;
            Boolean userEnrichmentExpected = false;
            for (SecurityLivePostureService.LoginSnapshot snapshot : snapshots) {
                userEnrichmentExpected =
                    userEnrichmentExpected || snapshot.userId != null;
            }
            System.assertEquals(
                userEnrichmentExpected ? 2 : 1,
                queriesUsed,
                'Login snapshots should use one LoginHistory query plus user enrichment only when user IDs exist.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiAndHighRiskCardsShareOneActiveUserRead() {
        try {
            seedEmptyOverrides();
            Integer overrideQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                0,
                Limits.getQueries() - overrideQueriesBefore,
                'Snapshot overrides should not acquire the active User population.'
            );

            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            Integer apiOnlyQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse apiOnlyResponse = SecurityLivePostureService.getLivePosture();
            Integer apiOnlyQueries = Limits.getQueries() - apiOnlyQueriesBefore;

            seedEmptyOverrides();
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            Integer highRiskOnlyQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse highRiskOnlyResponse = SecurityLivePostureService.getLivePosture();
            Integer highRiskOnlyQueries = Limits.getQueries() - highRiskOnlyQueriesBefore;

            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            Integer combinedQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse combinedResponse = SecurityLivePostureService.getLivePosture();
            Integer combinedQueries = Limits.getQueries() - combinedQueriesBefore;

            System.assert(apiOnlyQueries > 0);
            System.assert(highRiskOnlyQueries > 0);
            System.assertEquals(
                apiOnlyQueries + highRiskOnlyQueries - 1,
                combinedQueries,
                'The combined execution should reuse one active User query while preserving each card\'s downstream queries.'
            );
            assertCardsEquivalent(
                findCard(apiOnlyResponse, 'live.api.api_enabled_users_now'),
                findCard(combinedResponse, 'live.api.api_enabled_users_now'),
                'Sharing the source population must not change API Access output.'
            );
            assertCardsEquivalent(
                findCard(
                    highRiskOnlyResponse,
                    'live.identity.high_risk_permission_users_now'
                ),
                findCard(
                    combinedResponse,
                    'live.identity.high_risk_permission_users_now'
                ),
                'Sharing the source population must not change High-Risk Permission output.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiAndHighRiskDownstreamFailuresRemainIsolated() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                buildHighRiskPermissionSnapshot(
                    createSyntheticUserId(910),
                    new Set<String>{ 'Manage Users' }
                )
            };
            SecurityLivePostureService.forcedUnavailableSources.add(
                'apiAccessDownstream'
            );

            Integer apiFailureQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse apiUnavailableResponse = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                1,
                Limits.getQueries() - apiFailureQueriesBefore,
                'The API-specific downstream failure should occur after one shared active User read.'
            );
            System.assertEquals(
                false,
                findCard(
                        apiUnavailableResponse,
                        'live.api.api_enabled_users_now'
                    )
                    .isAvailable
            );
            System.assertEquals(
                '1',
                findCard(
                        apiUnavailableResponse,
                        'live.identity.high_risk_permission_users_now'
                    )
                    .displayValue
            );
            System.assertEquals(
                true,
                findCard(
                        apiUnavailableResponse,
                        'live.identity.high_risk_permission_users_now'
                    )
                    .isAvailable
            );

            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = new List<SecurityLivePostureService.ApiAccessSnapshot>{
                buildApiAccessSnapshot(
                    createSyntheticUserId(911),
                    'review.user@example.test',
                    'Review User',
                    'Standard User',
                    'Standard',
                    System.now().addDays(-1)
                )
            };
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            SecurityLivePostureService.forcedUnavailableSources.add(
                'highRiskPermissionsDownstream'
            );

            Integer highRiskFailureQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse highRiskUnavailableResponse = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                1,
                Limits.getQueries() - highRiskFailureQueriesBefore,
                'The High-Risk-specific downstream failure should occur after one shared active User read.'
            );
            System.assertEquals(
                '1',
                findCard(
                        highRiskUnavailableResponse,
                        'live.api.api_enabled_users_now'
                    )
                    .displayValue
            );
            System.assertEquals(
                true,
                findCard(
                        highRiskUnavailableResponse,
                        'live.api.api_enabled_users_now'
                    )
                    .isAvailable
            );
            System.assertEquals(
                false,
                findCard(
                        highRiskUnavailableResponse,
                        'live.identity.high_risk_permission_users_now'
                    )
                    .isAvailable
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiProfileHeadroomUsesCurrentRowsAndResetsOverrides() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer initialRemainingRows = Math.max(
                0,
                Limits.getLimitQueryRows() - Limits.getQueryRows()
            );
            System.assertEquals(
                initialRemainingRows,
                SecurityLivePostureService.getApiProfileRemainingRows()
            );
            Id currentProfileId = UserInfo.getProfileId();
            List<Profile> rows = [
                SELECT Id
                FROM Profile
                WHERE Id = :currentProfileId
                WITH USER_MODE
            ];
            System.assertEquals(1, rows.size());
            System.assertEquals(
                initialRemainingRows - 1,
                SecurityLivePostureService.getApiProfileRemainingRows(),
                'Profile headroom must reflect rows consumed since the previous check.'
            );

            for (
                Integer overrideRows : new List<Integer>{
                    -1,
                    0,
                    1,
                    2,
                    Limits.getLimitQueryRows(),
                    Limits.getLimitQueryRows() + 1
                }
            ) {
                SecurityLivePostureService.testApiProfileRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(
                        initialRemainingRows - 1,
                        Math.max(0, overrideRows)
                    ),
                    SecurityLivePostureService.getApiProfileRemainingRows(),
                    'The Profile seam must never increase current live headroom.'
                );
            }

            SecurityLivePostureService.testApiProfileRows = rows;
            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(
                null,
                SecurityLivePostureService.testApiProfileRows
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testApiProfileRemainingRowsOverride
            );
            System.assertEquals(
                initialRemainingRows - 1,
                SecurityLivePostureService.getApiProfileRemainingRows()
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiProfileEmptyIdsSkipQueryEvenWithNoHeadroom() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testApiProfileRemainingRowsOverride = 0;
            // A null fixture row proves the empty-ID path skips row processing as well.
            SecurityLivePostureService.testApiProfileRows = new List<Profile>{
                null
            };
            Integer queriesBefore = Limits.getQueries();
            Map<Id, Boolean> result = SecurityLivePostureService.getApiProfileEnabledById(
                new Set<Id>()
            );
            System.assertEquals(new Set<Id>(), result.keySet());
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiProfileInsufficientHeadroomStopsBeforeSoql() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Set<Id> requestedIds = new Set<Id>{
                Id.valueOf('00e000000000001'),
                Id.valueOf('00e000000000002')
            };
            for (Integer remainingRows : new List<Integer>{ 0, 1 }) {
                SecurityLivePostureService.testApiProfileRemainingRowsOverride = remainingRows;
                Integer queriesBefore = Limits.getQueries();
                Boolean failedClosed = false;
                try {
                    SecurityLivePostureService.getApiProfileEnabledById(
                        requestedIds
                    );
                } catch (Exception ex) {
                    failedClosed = true;
                    System.assertEquals(
                        'API access profile source is unavailable.',
                        ex.getMessage()
                    );
                }
                System.assertEquals(
                    true,
                    failedClosed,
                    'Two required rows cannot fit zero or one remaining row.'
                );
                System.assertEquals(
                    0,
                    Limits.getQueries() - queriesBefore,
                    'Headroom failure must precede real Profile SOQL.'
                );
            }

            seedEmptyOverrides();
            SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                buildHighRiskPermissionSnapshot(
                    createSyntheticUserId(918),
                    new Set<String>{ 'Manage Users' }
                )
            };
            SecurityLivePostureService.LivePostureCard expectedHighRiskCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.identity.high_risk_permission_users_now'
            );
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testApiProfileRemainingRowsOverride = 0;
            Integer cardQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                1,
                Limits.getQueries() - cardQueriesBefore,
                'Only the shared active User query may run before Profile headroom failure.'
            );
            assertApiProfileUnavailable(response);
            assertCardsEquivalent(
                expectedHighRiskCard,
                findCard(
                    response,
                    'live.identity.high_risk_permission_users_now'
                ),
                'API Profile headroom failure must preserve High-Risk Permission output.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiProfileExactHeadroomReturnsEveryRequestedId() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Id enabledId = Id.valueOf('00e000000000001');
            Id disabledId = Id.valueOf('00e000000000002');
            Set<Id> requestedIds = new Set<Id>{ enabledId, disabledId };
            SecurityLivePostureService.testApiProfileRemainingRowsOverride = requestedIds.size();
            SecurityLivePostureService.testApiProfileRows = new List<Profile>{
                new Profile(Id = disabledId, PermissionsApiEnabled = false),
                new Profile(Id = enabledId, PermissionsApiEnabled = true)
            };
            Map<Id, Boolean> result = SecurityLivePostureService.getApiProfileEnabledById(
                requestedIds
            );
            System.assertEquals(requestedIds, result.keySet());
            System.assertEquals(true, result.get(enabledId));
            System.assertEquals(
                false,
                result.get(disabledId),
                'A returned API-disabled Profile remains complete evidence.'
            );

            SecurityLivePostureService.testApiProfileRows = null;
            SecurityLivePostureService.testApiProfileRemainingRowsOverride = 1;
            Set<Id> currentProfileIds = new Set<Id>{ UserInfo.getProfileId() };
            Integer queriesBefore = Limits.getQueries();
            Map<Id, Boolean> realResult = SecurityLivePostureService.getApiProfileEnabledById(
                currentProfileIds
            );
            System.assertEquals(
                1,
                Limits.getQueries() - queriesBefore,
                'Exact one-row headroom must permit the real Profile query without an N+1 reserve.'
            );
            System.assertEquals(currentProfileIds, realResult.keySet());
            System.assertNotEquals(
                null,
                realResult.get(UserInfo.getProfileId())
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiProfileSubsetUsesOnlyRequestedUsableRows() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Id firstId = Id.valueOf('00e000000000001');
            Id missingId = Id.valueOf('00e000000000002');
            Id unrelatedId = Id.valueOf('00e000000000003');
            Set<Id> requestedIds = new Set<Id>{ firstId, missingId };
            SecurityLivePostureService.testApiProfileRemainingRowsOverride = requestedIds.size();
            SecurityLivePostureService.testApiProfileRows = new List<Profile>{
                new Profile(Id = firstId, PermissionsApiEnabled = true),
                new Profile(Id = firstId, PermissionsApiEnabled = true),
                new Profile(Id = unrelatedId, PermissionsApiEnabled = false)
            };
            Integer queriesBefore = Limits.getQueries();
            Map<Id, Boolean> subset = SecurityLivePostureService.getApiProfileEnabledById(requestedIds);
            System.assertEquals(new Set<Id>{ firstId }, subset.keySet());
            System.assertEquals(true, subset.get(firstId));

            Profile unusable = new Profile(Id = firstId);
            unusable.put('PermissionsApiEnabled', null);
            SecurityLivePostureService.testApiProfileRows = new List<Profile>{
                new Profile(Id = firstId, PermissionsApiEnabled = false),
                new Profile(Id = missingId)
            };
            subset = SecurityLivePostureService.getApiProfileEnabledById(requestedIds);
            System.assertEquals(new Set<Id>{ firstId }, subset.keySet());
            System.assertEquals(false, subset.get(firstId));

            SecurityLivePostureService.testApiProfileRows = new List<Profile>{ unusable };
            Boolean failedClosed = false;
            try {
                SecurityLivePostureService.getApiProfileEnabledById(new Set<Id>{ firstId });
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals('API access profile source is unavailable.', ex.getMessage());
            }
            System.assertEquals(true, failedClosed);
            System.assertEquals(0, Limits.getQueries() - queriesBefore);

            SecurityLivePostureService.testApiProfileRows = new List<Profile>{
                new Profile(Id = unrelatedId, PermissionsApiEnabled = true)
            };
            failedClosed = false;
            try {
                SecurityLivePostureService.getApiProfileEnabledById(new Set<Id>{ firstId });
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals('API access profile source is unavailable.', ex.getMessage());
            }
            System.assertEquals(true, failedClosed);
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiProfileCompleteOutputAndIncompleteCardIsolation() {
        try {
            List<User> activeUsers = [
                SELECT Id, Name, Username, ProfileId, Profile.Name, UserType, LastLoginDate
                FROM User
                WHERE Id = :UserInfo.getUserId()
                WITH USER_MODE
            ];
            System.assertEquals(1, activeUsers.size());
            Set<Id> profileIds = new Set<Id>{ activeUsers[0].ProfileId };
            List<Profile> completeRows = [
                SELECT Id, PermissionsApiEnabled
                FROM Profile
                WHERE Id IN :profileIds
                WITH USER_MODE
            ];
            System.assertEquals(
                profileIds,
                new Map<Id, Profile>(completeRows).keySet()
            );

            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 2;
            SecurityLivePostureService.testActiveUserRows = activeUsers;
            SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>();
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>();
            Integer baselineQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            Integer baselineQueries =
                Limits.getQueries() - baselineQueriesBefore;
            SecurityLivePostureService.LivePostureCard expectedApiCard = findCard(
                baseline,
                'live.api.api_enabled_users_now'
            );
            SecurityLivePostureService.LivePostureCard expectedHighRiskCard = findCard(
                baseline,
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(true, expectedApiCard.isAvailable);
            System.assertEquals(true, expectedHighRiskCard.isAvailable);
            System.assertEquals(null, expectedApiCard.warning);
            System.assertEquals(null, expectedHighRiskCard.warning);

            SecurityLivePostureService.testApiProfileRows = completeRows;
            SecurityLivePostureService.testApiProfileRemainingRowsOverride = profileIds.size();
            Integer completeQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse complete = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                baselineQueries - 1,
                Limits.getQueries() - completeQueriesBefore,
                'Only the API Profile query is replaced by the stage fixture.'
            );
            assertCardsEquivalent(
                expectedApiCard,
                findCard(complete, 'live.api.api_enabled_users_now'),
                'Complete Profile evidence at exact required headroom preserves API output.'
            );
            assertCardsEquivalent(
                expectedHighRiskCard,
                findCard(
                    complete,
                    'live.identity.high_risk_permission_users_now'
                ),
                'The API fixture must not affect real High-Risk Permission reads.'
            );

            List<Profile> incompleteRows = new List<Profile>();
            for (Profile row : completeRows) {
                if (row.Id != UserInfo.getProfileId()) {
                    incompleteRows.add(row);
                }
            }
            System.assertEquals(completeRows.size() - 1, incompleteRows.size());
            SecurityLivePostureService.testApiProfileRows = incompleteRows;
            // A real PermissionSet read would add a query if incomplete Profiles did not stop the API path.
            SecurityLivePostureService.testApiPermissionSetRows = null;
            Integer incompleteQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse incomplete = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                baselineQueries - 1,
                Limits.getQueries() - incompleteQueriesBefore,
                'Incomplete Profile evidence must fail before downstream API permission queries.'
            );
            assertApiProfileUnavailable(incomplete);
            assertCardsEquivalent(
                expectedHighRiskCard,
                findCard(
                    incomplete,
                    'live.identity.high_risk_permission_users_now'
                ),
                'One missing API Profile must preserve independently evaluated High-Risk Permission output.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskProfileHeadroomUsesCurrentRowsAndResetsOverrides() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer initialRemainingRows = Math.max(
                0,
                Limits.getLimitQueryRows() - Limits.getQueryRows()
            );
            System.assertEquals(
                initialRemainingRows,
                SecurityLivePostureService.getHighRiskProfileRemainingRows()
            );
            Id currentProfileId = UserInfo.getProfileId();
            List<Profile> rows = [
                SELECT Id
                FROM Profile
                WHERE Id = :currentProfileId
                WITH USER_MODE
            ];
            System.assertEquals(1, rows.size());
            System.assertEquals(
                initialRemainingRows - 1,
                SecurityLivePostureService.getHighRiskProfileRemainingRows(),
                'High-Risk Profile headroom must reflect newly consumed rows.'
            );

            for (
                Integer overrideRows : new List<Integer>{
                    -1,
                    0,
                    1,
                    2,
                    Limits.getLimitQueryRows(),
                    Limits.getLimitQueryRows() + 1
                }
            ) {
                SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = overrideRows;
                System.assertEquals(
                    Math.min(
                        initialRemainingRows - 1,
                        Math.max(0, overrideRows)
                    ),
                    SecurityLivePostureService.getHighRiskProfileRemainingRows(),
                    'The High-Risk Profile seam cannot increase live headroom.'
                );
            }

            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{
                rows[0]
            };
            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(
                null,
                SecurityLivePostureService.testHighRiskProfileRows
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride
            );
            System.assertEquals(
                initialRemainingRows - 1,
                SecurityLivePostureService.getHighRiskProfileRemainingRows()
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskProfileEmptyIdsOrUndiscoveredFieldsSkipQuery() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = 0;
            // Neither optional source path may inspect this invalid result fixture.
            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{
                null
            };
            Integer queriesBefore = Limits.getQueries();
            System.assertEquals(
                0,
                SecurityLivePostureService.getHighRiskProfileRows(
                        new Set<Id>(),
                        new Map<String, String>{
                            'Manage Users' => 'PermissionsManageUsers'
                        }
                    )
                    .size()
            );
            System.assertEquals(
                0,
                SecurityLivePostureService.getHighRiskProfileRows(
                        new Set<Id>{ UserInfo.getProfileId() },
                        new Map<String, String>()
                    )
                    .size(),
                'Undiscovered Profile fields must not make Profile evidence mandatory.'
            );
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskProfileInsufficientHeadroomStopsBeforeSoql() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Set<Id> requestedIds = new Set<Id>{
                Id.valueOf('00e000000000001'),
                Id.valueOf('00e000000000002')
            };
            for (Integer remainingRows : new List<Integer>{ 0, 1 }) {
                SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = remainingRows;
                Integer queriesBefore = Limits.getQueries();
                Boolean failedClosed = false;
                try {
                    SecurityLivePostureService.getHighRiskProfileRows(
                        requestedIds,
                        new Map<String, String>{
                            'Manage Users' => 'PermissionsManageUsers'
                        }
                    );
                } catch (Exception ex) {
                    failedClosed = true;
                    System.assertEquals(
                        'High-risk permission profile source is unavailable.',
                        ex.getMessage()
                    );
                }
                System.assertEquals(
                    true,
                    failedClosed,
                    'Two Profiles cannot fit zero or one row.'
                );
                System.assertEquals(0, Limits.getQueries() - queriesBefore);
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskProfileExactHeadroomAllowsCompleteFalseAndTrueRows() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Id firstId = Id.valueOf('00e000000000001');
            Id secondId = Id.valueOf('00e000000000002');
            Set<Id> requestedIds = new Set<Id>{ firstId, secondId };
            Map<String, String> fieldsByLabel = new Map<String, String>{
                'Manage Users' => 'PermissionsManageUsers'
            };
            SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = requestedIds.size();
            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{
                new Profile(Id = secondId, PermissionsManageUsers = false),
                new Profile(Id = firstId, PermissionsManageUsers = true)
            };
            List<SObject> rows = SecurityLivePostureService.getHighRiskProfileRows(
                requestedIds,
                fieldsByLabel
            );
            System.assertEquals(2, rows.size());
            System.assertEquals(secondId, rows[0].Id);
            System.assertEquals(false, rows[0].get('PermissionsManageUsers'));
            System.assertEquals(firstId, rows[1].Id);
            System.assertEquals(true, rows[1].get('PermissionsManageUsers'));

            SecurityLivePostureService.testHighRiskProfileRows = null;
            SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = 1;
            Integer queriesBefore = Limits.getQueries();
            List<SObject> realRows = SecurityLivePostureService.getHighRiskProfileRows(
                new Set<Id>{ UserInfo.getProfileId() },
                fieldsByLabel
            );
            System.assertEquals(1, Limits.getQueries() - queriesBefore);
            System.assertEquals(1, realRows.size());
            System.assertEquals(UserInfo.getProfileId(), realRows[0].Id);
            System.assertNotEquals(
                null,
                realRows[0].get('PermissionsManageUsers')
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskProfileSubsetUsesOnlyRequestedRows() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Id firstId = Id.valueOf('00e000000000001');
            Id missingId = Id.valueOf('00e000000000002');
            Id unrelatedId = Id.valueOf('00e000000000003');
            Set<Id> requestedIds = new Set<Id>{ firstId, missingId };
            SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = requestedIds.size();
            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{
                new Profile(Id = firstId, PermissionsManageUsers = true),
                new Profile(Id = firstId, PermissionsManageUsers = true),
                new Profile(Id = unrelatedId, PermissionsManageUsers = false)
            };
            Integer queriesBefore = Limits.getQueries();
            List<SObject> subset = SecurityLivePostureService.getHighRiskProfileRows(
                requestedIds,
                new Map<String, String>{ 'Manage Users' => 'PermissionsManageUsers' }
            );
            System.assertEquals(1, subset.size());
            System.assertEquals(firstId, subset[0].Id);

            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{
                new Profile(Id = firstId, PermissionsManageUsers = false),
                new Profile(Id = missingId)
            };
            subset = SecurityLivePostureService.getHighRiskProfileRows(
                requestedIds,
                new Map<String, String>{ 'Manage Users' => 'PermissionsManageUsers' }
            );
            System.assertEquals(1, subset.size());
            System.assertEquals(firstId, subset[0].Id);

            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{
                new Profile(Id = firstId)
            };
            Boolean failedClosed = false;
            try {
                SecurityLivePostureService.getHighRiskProfileRows(
                    new Set<Id>{ firstId },
                    new Map<String, String>{ 'Manage Users' => 'PermissionsManageUsers' }
                );
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals('High-risk permission profile source is unavailable.', ex.getMessage());
            }
            System.assertEquals(true, failedClosed);
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskProfileCompleteOutputAndFailuresPreserveApiCard() {
        try {
            List<User> activeUsers = [
                SELECT Id, Name, Username, ProfileId, Profile.Name, UserType, LastLoginDate
                FROM User
                WHERE Id = :UserInfo.getUserId()
                WITH USER_MODE
            ];
            System.assertEquals(1, activeUsers.size());
            Set<Id> profileIds = new Set<Id>{ activeUsers[0].ProfileId };
            List<SObject> completeRows = SecurityLivePostureService.getHighRiskProfileRows(
                profileIds,
                getHighRiskProfileFixtureFields()
            );

            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 2;
            SecurityLivePostureService.testActiveUserRows = activeUsers;
            SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>();
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>();
            Integer baselineQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            Integer baselineQueries =
                Limits.getQueries() - baselineQueriesBefore;
            SecurityLivePostureService.LivePostureCard expectedApiCard = findCard(
                baseline,
                'live.api.api_enabled_users_now'
            );
            SecurityLivePostureService.LivePostureCard expectedHighRiskCard = findCard(
                baseline,
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(true, expectedApiCard.isAvailable);
            System.assertEquals(true, expectedHighRiskCard.isAvailable);
            System.assertEquals(null, expectedApiCard.warning);
            System.assertEquals(null, expectedHighRiskCard.warning);

            Profile exportReportsOnlyProfile = new Profile(
                Id = activeUsers[0].ProfileId
            );
            for (String fieldName : getHighRiskProfileFixtureFields().values()) {
                exportReportsOnlyProfile.put(fieldName, false);
            }
            exportReportsOnlyProfile.PermissionsExportReport = true;
            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{
                exportReportsOnlyProfile
            };
            SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = profileIds.size();
            SecurityLivePostureService.LivePostureResponse exportReportsOnlyResponse = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard exportReportsOnlyCard = findCard(
                exportReportsOnlyResponse,
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(true, exportReportsOnlyCard.isAvailable);
            System.assertEquals(1, exportReportsOnlyCard.countValue);
            System.assertEquals(1, exportReportsOnlyCard.detailRows.size());
            System.assert(
                exportReportsOnlyCard.detailRows[0].detail.contains('Export Reports')
            );

            SecurityLivePostureService.testHighRiskProfileRows = completeRows;
            SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = profileIds.size();
            Integer completeQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse complete = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                baselineQueries - 1,
                Limits.getQueries() - completeQueriesBefore
            );
            assertCardsEquivalent(
                expectedHighRiskCard,
                findCard(
                    complete,
                    'live.identity.high_risk_permission_users_now'
                ),
                'Complete Profile evidence at exact headroom must preserve High-Risk output.'
            );
            assertCardsEquivalent(
                expectedApiCard,
                findCard(complete, 'live.api.api_enabled_users_now'),
                'The High-Risk Profile fixture must not affect real API evidence.'
            );

            List<SObject> incompleteRows = new List<SObject>();
            for (SObject row : completeRows) {
                if (row.Id != UserInfo.getProfileId()) {
                    incompleteRows.add(row);
                }
            }
            System.assertEquals(completeRows.size() - 1, incompleteRows.size());
            for (
                Boolean insufficientHeadroom : new List<Boolean>{ false, true }
            ) {
                SecurityLivePostureService.testHighRiskProfileRows = insufficientHeadroom
                    ? null
                    : incompleteRows;
                SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = insufficientHeadroom
                    ? 0
                    : profileIds.size();
                Integer failureQueriesBefore = Limits.getQueries();
                SecurityLivePostureService.LivePostureResponse failed = SecurityLivePostureService.getLivePosture();
                System.assertEquals(
                    1,
                    Limits.getQueries() - failureQueriesBefore,
                    'Only API Profile may query; High-Risk PermissionSet processing must not run.'
                );
                assertHighRiskProfileUnavailable(failed);
                assertCardsEquivalent(
                    expectedApiCard,
                    findCard(failed, 'live.api.api_enabled_users_now'),
                    'Incomplete or over-budget High-Risk Profiles must preserve independently evaluated API output.'
                );
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskProfilesWithAllSupportedPermissionsFalseAreComplete() {
        try {
            List<SObject> falseRows = new List<SObject>();
            Map<String, String> fieldsByLabel = getHighRiskProfileFixtureFields();
            Set<Id> profileIds = new Set<Id>();
            for (User userRecord : [
                SELECT ProfileId
                FROM User
                WHERE IsActive = TRUE
                WITH USER_MODE
                LIMIT 50000
            ]) {
                profileIds.add(userRecord.ProfileId);
            }
            for (Id profileId : profileIds) {
                Profile row = new Profile(Id = profileId);
                for (String fieldName : fieldsByLabel.values()) {
                    row.put(fieldName, false);
                }
                falseRows.add(row);
            }
            System.assert(!falseRows.isEmpty());
            seedEmptyOverrides();
            SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
            SecurityLivePostureService.testHighRiskProfileRows = falseRows;
            SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = profileIds.size();
            Integer queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard card = findCard(
                response,
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(
                true,
                card.isAvailable,
                'Returned all-false Profiles remain complete evidence.'
            );
            System.assertEquals('Ready', card.status);
            System.assertNotEquals(null, card.countValue);
            System.assertEquals(null, card.warning);
            System.assert(
                Limits.getQueries() - queriesBefore >= 2,
                'Shared User and unchanged High-Risk PermissionSet evidence must still query.'
            );
            System.assertEquals('Ready', response.status);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void partialProfileVisibilityLimitsBothCardsAndKeepsUnknownsUnknown() {
        try {
            seedEmptyOverrides();
            Id automatedUserId = createSyntheticUserId(951);
            Id integrationUserId = createSyntheticUserId(952);
            Id standardUserId = createSyntheticUserId(953);
            Id automatedProfileId = Id.valueOf('00e000000000951');
            Id integrationProfileId = Id.valueOf('00e000000000952');
            Id standardProfileId = Id.valueOf('00e000000000953');
            List<User> activeUsers = new List<User>{
                buildLivePostureUserRow(automatedUserId, automatedProfileId, 'AutomatedProcess', 'Automated User', 'automated@example.test'),
                buildLivePostureUserRow(integrationUserId, integrationProfileId, 'CloudIntegrationUser', 'Integration User', 'integration@example.test'),
                buildLivePostureUserRow(standardUserId, standardProfileId, 'Standard', 'Standard User', 'standard@example.test')
            };
            seedLivePostureProfileFixtures(activeUsers, standardProfileId);

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            for (String key : new List<String>{
                'live.api.api_enabled_users_now',
                'live.identity.high_risk_permission_users_now'
            }) {
                SecurityLivePostureService.LivePostureCard card = findCard(response, key);
                System.assertEquals(true, card.isAvailable);
                System.assertEquals('Ready', card.status);
                System.assertEquals(0, card.countValue);
                System.assertEquals('Info', card.severity);
                System.assertNotEquals(null, card.warning);
                System.assert(card.warning.contains('2 of 3'));
                System.assert(card.warning.contains('AutomatedProcess: 1'));
                System.assert(card.warning.contains('CloudIntegrationUser: 1'));
                System.assert(
                    card.warning.indexOf('AutomatedProcess: 1') <
                    card.warning.indexOf('CloudIntegrationUser: 1')
                );
                System.assert(card.warning.contains('count may be understated'));
                if (key == 'live.api.api_enabled_users_now') {
                    System.assertNotEquals(
                        'No active users with API access were visible right now.',
                        card.summary
                    );
                } else {
                    System.assertNotEquals(
                        'No active users with currently visible high-risk permission grants were found.',
                        card.summary
                    );
                }
                System.assert(!card.warning.contains(String.valueOf(automatedUserId)));
                System.assert(!card.warning.contains(String.valueOf(integrationUserId)));
                System.assert(!card.warning.contains(String.valueOf(automatedProfileId)));
                System.assert(!card.warning.contains(String.valueOf(integrationProfileId)));
                System.assert(!card.warning.contains('Automated User'));
                System.assert(!card.warning.contains('Integration User'));
                System.assert(!card.warning.contains('automated@example.test'));
                System.assert(!card.warning.contains('integration@example.test'));
                System.assert(response.warnings.contains(card.warning));
                System.assertEquals(card.warning, card.detailMessage);
            }

            List<User> usersWithNullProfile = new List<User>();
            usersWithNullProfile.addAll(activeUsers);
            usersWithNullProfile.add(
                buildLivePostureUserRow(
                    createSyntheticUserId(954),
                    null,
                    null,
                    'Unknown Profile User',
                    'unknown@example.test'
                )
            );
            SecurityLivePostureService.testActiveUserRows = usersWithNullProfile;
            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 5;
            SecurityLivePostureService.LivePostureResponse nullProfileResponse = SecurityLivePostureService.getLivePosture();
            for (String key : new List<String>{
                'live.api.api_enabled_users_now',
                'live.identity.high_risk_permission_users_now'
            }) {
                String warning = findCard(nullProfileResponse, key).warning;
                System.assert(warning.contains('3 of 4'));
                System.assert(warning.contains('Unknown: 1'));
            }
            SecurityLivePostureService.testActiveUserRows = activeUsers;
            SecurityLivePostureService.testActiveUserRemainingRowsOverride = 4;

            SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>{
                buildApiPermissionSetRow()
            };
            SecurityLivePostureService.testApiPermissionSetAssignmentRows = new List<PermissionSetAssignment>{
                buildApiPermissionSetAssignmentRow(automatedUserId)
            };
            SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride = 2;
            SecurityLivePostureService.testApiPermissionSetAssignmentRemainingRowsOverride = 2;
            List<SecurityLivePostureService.ApiAccessSnapshot> apiSnapshots = SecurityLivePostureService.getApiAccessSnapshots(
                new SecurityLivePostureService.LivePostureRequestContext()
            );
            System.assertEquals(1, apiSnapshots.size());
            System.assertEquals(automatedUserId, apiSnapshots[0].userId);
            System.assertEquals(null, apiSnapshots[0].profileApiEnabled);
            System.assertEquals(1, apiSnapshots[0].permissionSetNames.size());
            SecurityLivePostureService.LivePostureCard permissionSetApiCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.api.api_enabled_users_now'
            );
            System.assertEquals(1, permissionSetApiCard.countValue);
            System.assertEquals('Ready', permissionSetApiCard.status);
            System.assertEquals(true, permissionSetApiCard.isAvailable);
            System.assertNotEquals(null, permissionSetApiCard.warning);
            System.assertEquals(1, permissionSetApiCard.detailRows.size());
            System.assertEquals('Automated User', permissionSetApiCard.detailRows[0].title);

            Id highRiskSetId = createSyntheticId('0PS');
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>{
                new PermissionSet(Id = highRiskSetId, PermissionsViewAllData = true)
            };
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = new List<PermissionSetAssignment>{
                new PermissionSetAssignment(AssigneeId = automatedUserId, PermissionSetId = highRiskSetId)
            };
            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 2;
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride = 2;
            SecurityLivePostureService.LivePostureCard permissionSetHighRiskCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(1, permissionSetHighRiskCard.countValue);
            System.assertEquals(true, permissionSetHighRiskCard.isAvailable);
            System.assertEquals('Ready', permissionSetHighRiskCard.status);
            System.assertNotEquals(null, permissionSetHighRiskCard.warning);
            System.assertEquals(1, permissionSetHighRiskCard.detailRows.size());
            System.assertEquals('Automated User', permissionSetHighRiskCard.detailRows[0].title);

            SecurityLivePostureService.testApiProfileRows = new List<Profile>();
            SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>();
            SecurityLivePostureService.LivePostureResponse totalLoss = SecurityLivePostureService.getLivePosture();
            assertApiProfileUnavailable(totalLoss);
            assertHighRiskProfileUnavailable(totalLoss);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskAssignmentHeadroomUsesCurrentRowsAndResets() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer initialRemainingRows = Math.max(
                0,
                Limits.getLimitQueryRows() - Limits.getQueryRows()
            );
            System.assertEquals(
                initialRemainingRows,
                SecurityLivePostureService.getHighRiskPermissionSetAssignmentRemainingRows()
            );
            Id currentProfileId = UserInfo.getProfileId();
            List<Profile> rows = [
                SELECT Id
                FROM Profile
                WHERE Id = :currentProfileId
                WITH USER_MODE
            ];
            System.assertEquals(1, rows.size());
            System.assertEquals(
                initialRemainingRows - 1,
                SecurityLivePostureService.getHighRiskPermissionSetAssignmentRemainingRows(),
                'Assignment headroom must reflect rows consumed by earlier stages.'
            );
            for (
                Integer overrideRows : new List<Integer>{
                    -1, 0, 1, 2,
                    Limits.getLimitQueryRows(),
                    Limits.getLimitQueryRows() + 1
                }
            ) {
                SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride = overrideRows;
                Integer remainingRows = SecurityLivePostureService.getHighRiskPermissionSetAssignmentRemainingRows();
                Integer payloadLimit = SecurityLivePostureService.calculateHighRiskPermissionSetAssignmentPayloadLimit(
                    remainingRows
                );
                System.assertEquals(
                    Math.min(initialRemainingRows - 1, Math.max(0, overrideRows)),
                    remainingRows,
                    'The assignment override cannot increase live headroom.'
                );
                System.assertEquals(
                    Math.min(50000, Math.max(0, remainingRows - 1)),
                    payloadLimit
                );
                if (remainingRows > 0) {
                    System.assert(payloadLimit + 1 <= remainingRows);
                }
            }
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = new List<PermissionSetAssignment>{ null };
            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(
                null,
                SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows
            );
            System.assertEquals(
                initialRemainingRows - 1,
                SecurityLivePostureService.getHighRiskPermissionSetAssignmentRemainingRows()
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskAssignmentNoRiskyIdsPreservesProfileEvidence() {
        try {
            seedHighRiskPermissionSetOverrides(new List<SObject>());
            for (SObject row : SecurityLivePostureService.testHighRiskProfileRows) {
                row.put('PermissionsViewAllData', true);
            }
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard expectedCard = findCard(
                baseline,
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(true, expectedCard.isAvailable);
            System.assert(expectedCard.countValue > 0);

            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride = 0;
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = new List<PermissionSetAssignment>{ null };
            // Both an empty population and all-false sets yield no risky IDs.
            for (Integer populationSize : new List<Integer>{ 0, 1 }) {
                if (populationSize == 1) {
                    SecurityLivePostureService.testHighRiskPermissionSetRows.add(
                        new PermissionSet(
                            Id = createSyntheticId('0PS'),
                            PermissionsViewAllData = false
                        )
                    );
                }
                Integer queriesBefore = Limits.getQueries();
                SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
                System.assertEquals(
                    0,
                    Limits.getQueries() - queriesBefore,
                    'No risky IDs must skip assignment headroom, fixture and SOQL.'
                );
                assertCardsEquivalent(
                    expectedCard,
                    findCard(response, 'live.identity.high_risk_permission_users_now'),
                    'Complete Profile-only evidence must remain valid.'
                );
                assertCardsEquivalent(
                    findCard(baseline, 'live.api.api_enabled_users_now'),
                    findCard(response, 'live.api.api_enabled_users_now'),
                    'Skipped High-Risk assignments must leave API Access unchanged.'
                );
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskAssignmentZeroHeadroomStopsBeforeSoql() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            Integer rowsBefore = Limits.getQueryRows();
            Boolean failedClosed = false;
            try {
                SecurityLivePostureService.getHighRiskPermissionSetAssignmentRows(
                    new Set<Id>{ UserInfo.getUserId() },
                    new Map<Id, Set<String>>{
                        createSyntheticId('0PS') => new Set<String>{ 'View All Data' }
                    }
                );
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals(
                    'High-risk permission set assignment source is unavailable.',
                    ex.getMessage()
                );
            }
            System.assertEquals(true, failedClosed);
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
            System.assertEquals(0, Limits.getQueryRows() - rowsBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskAssignmentOneRowEmptyPreservesCompleteOutput() {
        try {
            seedHighRiskPermissionSetOverrides(new List<SObject>());
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.testHighRiskPermissionSetRows.add(
                new PermissionSet(
                    Id = createSyntheticId('0PS'),
                    PermissionsViewAllData = true
                )
            );
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride = 1;
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = new List<PermissionSetAssignment>();
            for (Boolean useFixture : new List<Boolean>{ true, false }) {
                if (!useFixture) {
                    // The synthetic set has no persisted assignments: exercise real LIMIT 1.
                    SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = null;
                }
                Integer queriesBefore = Limits.getQueries();
                SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
                System.assertEquals(useFixture ? 0 : 1, Limits.getQueries() - queriesBefore);
                SecurityLivePostureService.LivePostureCard card = findCard(
                    response,
                    'live.identity.high_risk_permission_users_now'
                );
                System.assertEquals(true, card.isAvailable);
                System.assertEquals('Ready', card.status);
                System.assertEquals(0, card.countValue);
                System.assertEquals(false, card.isClickable);
                System.assertEquals(0, card.detailRows.size());
                assertCardsEquivalent(
                    findCard(baseline, 'live.identity.high_risk_permission_users_now'),
                    card,
                    'Zero assignments at one-row headroom are complete empty evidence.'
                );
                assertCardsEquivalent(
                    findCard(baseline, 'live.api.api_enabled_users_now'),
                    findCard(response, 'live.api.api_enabled_users_now'),
                    'Empty High-Risk assignments must preserve real API output.'
                );
            }

            for (SObject row : SecurityLivePostureService.testHighRiskProfileRows) {
                row.put('PermissionsViewAllData', true);
            }
            SecurityLivePostureService.LivePostureCard profileCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(true, profileCard.isAvailable);
            System.assert(profileCard.countValue > 0);
            System.assert(JSON.serialize(profileCard.detailRows).contains('View All Data'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskAssignmentCompletePopulationPreservesLabelsAndApi() {
        try {
            Id firstSetId = createSyntheticId('0PS');
            Id secondSetId = '0PS000000000001';
            seedHighRiskPermissionSetOverrides(new List<SObject>{
                new PermissionSet(Id = firstSetId, PermissionsViewAllData = true),
                new PermissionSet(Id = secondSetId, PermissionsManageUsers = true)
            });
            PermissionSetAssignment firstAssignment = new PermissionSetAssignment(
                AssigneeId = UserInfo.getUserId(),
                PermissionSetId = firstSetId
            );
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = new List<PermissionSetAssignment>{
                firstAssignment,
                new PermissionSetAssignment(
                    AssigneeId = UserInfo.getUserId(),
                    PermissionSetId = secondSetId
                ),
                firstAssignment
            };
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard expectedCard = findCard(
                baseline,
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(true, expectedCard.isAvailable);
            System.assertEquals(1, expectedCard.countValue);
            System.assertEquals(true, expectedCard.isClickable);
            System.assertEquals(1, expectedCard.detailRows.size());
            System.assert(JSON.serialize(expectedCard.detailRows).contains('View All Data'));
            System.assert(JSON.serialize(expectedCard.detailRows).contains('Manage Users'));

            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride = 4;
            Integer queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
            assertCardsEquivalent(
                expectedCard,
                findCard(response, 'live.identity.high_risk_permission_users_now'),
                'A complete payload must preserve label merging and deduplication.'
            );
            assertCardsEquivalent(
                findCard(baseline, 'live.api.api_enabled_users_now'),
                findCard(response, 'live.api.api_enabled_users_now'),
                'Bounded High-Risk assignments must preserve real API output.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskAssignmentTruncationStopsLabelsAndFailsOnlyHighRisk() {
        try {
            Id permissionSetId = createSyntheticId('0PS');
            seedHighRiskPermissionSetOverrides(new List<SObject>{
                new PermissionSet(Id = permissionSetId, PermissionsViewAllData = true)
            });
            for (SObject row : SecurityLivePostureService.testHighRiskProfileRows) {
                row.put('PermissionsViewAllData', true);
            }
            PermissionSetAssignment positiveRow = new PermissionSetAssignment(
                AssigneeId = UserInfo.getUserId(),
                PermissionSetId = permissionSetId
            );
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = new List<PermissionSetAssignment>{ positiveRow };
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            System.assert(findCard(baseline, 'live.identity.high_risk_permission_users_now').countValue > 0);
            SecurityLivePostureService.LivePostureCard expectedApiCard = findCard(
                baseline,
                'live.api.api_enabled_users_now'
            );
            System.assertEquals(true, expectedApiCard.isAvailable);

            for (Integer remainingRows : new List<Integer>{ 0, 1, 2 }) {
                SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride = remainingRows;
                SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = remainingRows == 0
                    ? null
                    : (remainingRows == 1
                          ? new List<PermissionSetAssignment>{ positiveRow }
                          // Null would fail label aggregation; the third row exceeds the probe.
                          : new List<PermissionSetAssignment>{ null, positiveRow, null });
                Integer queriesBefore = Limits.getQueries();
                Boolean failedClosed = false;
                try {
                    SecurityLivePostureService.getHighRiskPermissionSetAssignmentRows(
                        new Set<Id>{ UserInfo.getUserId() },
                        new Map<Id, Set<String>>{
                            permissionSetId => new Set<String>{ 'View All Data' }
                        }
                    );
                } catch (Exception ex) {
                    failedClosed = true;
                    System.assertEquals(
                        remainingRows == 0
                            ? 'High-risk permission set assignment source is unavailable.'
                            : 'High-risk permission set assignment source exceeded safe query capacity.',
                        ex.getMessage(),
                        'Capacity must fail before assignment labels can be merged.'
                    );
                }
                System.assertEquals(true, failedClosed);
                System.assertEquals(0, Limits.getQueries() - queriesBefore);
                SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
                System.assertEquals(
                    0,
                    Limits.getQueries() - queriesBefore,
                    'The failed assignment source must not execute SOQL.'
                );
                assertHighRiskPermissionSetUnavailable(response);
                assertCardsEquivalent(
                    expectedApiCard,
                    findCard(response, 'live.api.api_enabled_users_now'),
                    'Assignment failure must preserve independent real API evaluation.'
                );
            }
            System.assertEquals(
                3,
                SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows.size(),
                'The bounded copy must not mutate the supplied fixture.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskPermissionSetHeadroomUsesCurrentRowsAndResets() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer initialRemainingRows = Math.max(
                0,
                Limits.getLimitQueryRows() - Limits.getQueryRows()
            );
            System.assertEquals(
                initialRemainingRows,
                SecurityLivePostureService.getHighRiskPermissionSetRemainingRows()
            );
            Id currentProfileId = UserInfo.getProfileId();
            List<Profile> rows = [
                SELECT Id
                FROM Profile
                WHERE Id = :currentProfileId
                WITH USER_MODE
            ];
            System.assertEquals(1, rows.size());
            System.assertEquals(
                initialRemainingRows - 1,
                SecurityLivePostureService.getHighRiskPermissionSetRemainingRows(),
                'PermissionSet headroom must reflect rows consumed by earlier stages.'
            );

            for (
                Integer overrideRows : new List<Integer>{
                    -1,
                    0,
                    1,
                    2,
                    Limits.getLimitQueryRows(),
                    Limits.getLimitQueryRows() + 1
                }
            ) {
                SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = overrideRows;
                Integer remainingRows = SecurityLivePostureService.getHighRiskPermissionSetRemainingRows();
                Integer payloadLimit = SecurityLivePostureService.calculateHighRiskPermissionSetPayloadLimit(
                    remainingRows
                );
                System.assertEquals(
                    Math.min(
                        initialRemainingRows - 1,
                        Math.max(0, overrideRows)
                    ),
                    remainingRows,
                    'The PermissionSet seam cannot increase current live headroom.'
                );
                System.assertEquals(
                    Math.min(50000, Math.max(0, remainingRows - 1)),
                    payloadLimit
                );
                if (remainingRows > 0) {
                    System.assert(payloadLimit + 1 <= remainingRows);
                }
            }

            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>{
                null
            };
            SecurityLivePostureService.testHighRiskPermissionSetFieldsUnavailable = true;
            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(
                null,
                SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testHighRiskPermissionSetRows
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testHighRiskPermissionSetFieldsUnavailable
            );
            System.assertEquals(
                initialRemainingRows - 1,
                SecurityLivePostureService.getHighRiskPermissionSetRemainingRows()
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskPermissionSetEmptyFieldsSkipAcquisition() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 0;
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>{
                null
            };
            Integer queriesBefore = Limits.getQueries();
            System.assertEquals(
                0,
                SecurityLivePostureService.getHighRiskPermissionSetRows(
                        new Map<String, String>()
                    )
                    .size(),
                'Unavailable optional fields must skip both the budget check and row fixture.'
            );
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskPermissionSetZeroHeadroomStopsBeforeSoql() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 0;
            Integer queriesBefore = Limits.getQueries();
            Integer rowsBefore = Limits.getQueryRows();
            Boolean failedClosed = false;
            try {
                SecurityLivePostureService.getHighRiskPermissionSetRows(
                    new Map<String, String>{
                        'View All Data' => 'PermissionsViewAllData'
                    }
                );
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals(
                    'High-risk permission set source is unavailable.',
                    ex.getMessage()
                );
            }
            System.assertEquals(true, failedClosed);
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
            System.assertEquals(0, Limits.getQueryRows() - rowsBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskPermissionSetOneRowProbeDistinguishesEmptyAndTruncated() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Map<String, String> fieldsByLabel = new Map<String, String>{
                'View All Data' => 'PermissionsViewAllData'
            };
            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 1;
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>();
            Integer queriesBefore = Limits.getQueries();
            System.assertEquals(
                0,
                SecurityLivePostureService.getHighRiskPermissionSetRows(
                        fieldsByLabel
                    )
                    .size()
            );
            SecurityLivePostureService.testHighRiskPermissionSetRows.add(
                new PermissionSet(
                    Id = createSyntheticId('0PS'),
                    PermissionsViewAllData = true
                )
            );
            Boolean failedClosed = false;
            try {
                SecurityLivePostureService.getHighRiskPermissionSetRows(
                    fieldsByLabel
                );
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals(
                    'High-risk permission set source exceeded safe query capacity.',
                    ex.getMessage()
                );
            }
            System.assertEquals(
                true,
                failedClosed,
                'A one-row result exceeds a zero-row payload.'
            );
            System.assertEquals(0, Limits.getQueries() - queriesBefore);

            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 3;
            SecurityLivePostureService.testHighRiskPermissionSetRows.add(
                new PermissionSet(
                    Id = '0PS000000000001',
                    PermissionsViewAllData = false
                )
            );
            System.assertEquals(
                SecurityLivePostureService.testHighRiskPermissionSetRows,
                SecurityLivePostureService.getHighRiskPermissionSetRows(
                    fieldsByLabel
                ),
                'A complete two-row population must retain the existing permission fields.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskPermissionSetRealQueryUsesOneRowProbe() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            insert new PermissionSet(
                Name = 'Synthetic_High_Risk_Probe',
                Label = 'Synthetic High Risk Probe'
            );
            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 1;
            Integer queriesBefore = Limits.getQueries();
            Integer rowsBefore = Limits.getQueryRows();
            Boolean failedClosed = false;
            try {
                SecurityLivePostureService.getHighRiskPermissionSetRows(
                    new Map<String, String>{
                        'View All Data' => 'PermissionsViewAllData'
                    }
                );
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals(
                    'High-risk permission set source exceeded safe query capacity.',
                    ex.getMessage()
                );
            }
            System.assertEquals(true, failedClosed);
            System.assertEquals(1, Limits.getQueries() - queriesBefore);
            System.assertEquals(
                1,
                Limits.getQueryRows() - rowsBefore,
                'Real dynamic SOQL must respect the one-row probe.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskPermissionSetCompleteAndEmptyCardsPreserveApi() {
        try {
            PermissionSet permissionSetRecord = new PermissionSet(
                Id = createSyntheticId('0PS'),
                PermissionsViewAllData = true
            );
            seedHighRiskPermissionSetOverrides(
                new List<SObject>{ permissionSetRecord }
            );
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRemainingRowsOverride = 2;
            SecurityLivePostureService.testHighRiskPermissionSetAssignmentRows = new List<PermissionSetAssignment>{
                new PermissionSetAssignment(
                    AssigneeId = UserInfo.getUserId(),
                    PermissionSetId = permissionSetRecord.Id
                )
            };
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard expectedHighRiskCard = findCard(
                baseline,
                'live.identity.high_risk_permission_users_now'
            );
            SecurityLivePostureService.LivePostureCard expectedApiCard = findCard(
                baseline,
                'live.api.api_enabled_users_now'
            );
            System.assertEquals(true, expectedHighRiskCard.isAvailable);
            System.assertEquals(1, expectedHighRiskCard.countValue);
            System.assertEquals(true, expectedHighRiskCard.isClickable);
            System.assert(
                JSON.serialize(expectedHighRiskCard.detailRows)
                    .contains('View All Data')
            );
            System.assertEquals(true, expectedApiCard.isAvailable);

            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 2;
            Integer queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse complete = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                0,
                Limits.getQueries() - queriesBefore,
                'All complete card sources use the fixed row seams.'
            );
            assertCardsEquivalent(
                expectedHighRiskCard,
                findCard(
                    complete,
                    'live.identity.high_risk_permission_users_now'
                ),
                'A complete one-set payload must preserve permission labels and output.'
            );
            assertCardsEquivalent(
                expectedApiCard,
                findCard(complete, 'live.api.api_enabled_users_now'),
                'High-Risk PermissionSet headroom must leave API evidence unchanged.'
            );

            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 1;
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>();
            queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse empty = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard emptyCard = findCard(
                empty,
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(
                0,
                Limits.getQueries() - queriesBefore,
                'A complete empty PermissionSet source needs no assignments.'
            );
            System.assertEquals(true, emptyCard.isAvailable);
            System.assertEquals(0, emptyCard.countValue);
            System.assertEquals('Ready', emptyCard.status);
            System.assertEquals(false, emptyCard.isClickable);
            System.assertEquals(0, emptyCard.detailRows.size());
            assertCardsEquivalent(
                expectedApiCard,
                findCard(empty, 'live.api.api_enabled_users_now'),
                'A complete empty High-Risk source must preserve API output.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskPermissionSetTruncationStopsLabelsAssignmentsAndDetails() {
        try {
            PermissionSet positiveRow = new PermissionSet(
                Id = createSyntheticId('0PS'),
                PermissionsViewAllData = true
            );
            seedHighRiskPermissionSetOverrides(
                new List<SObject>{ positiveRow }
            );
            SecurityLivePostureService.LivePostureCard expectedApiCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.api.api_enabled_users_now'
            );
            // The third fixture row exceeds the safe two-row probe and must be clipped.
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>{
                null,
                positiveRow,
                null
            };
            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 2;
            Integer queriesBefore = Limits.getQueries();
            Boolean failedClosed = false;
            try {
                SecurityLivePostureService.getHighRiskPermissionSetRows(
                    new Map<String, String>{
                        'View All Data' => 'PermissionsViewAllData'
                    }
                );
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals(
                    'High-risk permission set source exceeded safe query capacity.',
                    ex.getMessage(),
                    'Acquisition must fail before returning any rows for label evaluation.'
                );
            }
            System.assertEquals(true, failedClosed);
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
            System.assertEquals(
                3,
                SecurityLivePostureService.testHighRiskPermissionSetRows.size(),
                'Clipping must not mutate the input fixture.'
            );

            for (Integer remainingRows : new List<Integer>{ 0, 1, 2 }) {
                SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = remainingRows;
                SecurityLivePostureService.testHighRiskPermissionSetRows = remainingRows ==
                    0
                    ? null
                    : new List<SObject>{ positiveRow };
                if (remainingRows == 2) {
                    SecurityLivePostureService.testHighRiskPermissionSetRows.add(
                        new PermissionSet(
                            Id = '0PS000000000001',
                            PermissionsViewAllData = true
                        )
                    );
                }
                queriesBefore = Limits.getQueries();
                SecurityLivePostureService.LivePostureResponse failed = SecurityLivePostureService.getLivePosture();
                System.assertEquals(
                    0,
                    Limits.getQueries() - queriesBefore,
                    'Zero headroom or truncation must stop before PermissionSet SOQL/assignment SOQL.'
                );
                assertHighRiskPermissionSetUnavailable(failed);
                assertCardsEquivalent(
                    expectedApiCard,
                    findCard(failed, 'live.api.api_enabled_users_now'),
                    'Incomplete High-Risk PermissionSet evidence must preserve independent API output.'
                );
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void highRiskPermissionSetUnavailableFieldsPreserveProfileOnlyCard() {
        try {
            seedHighRiskPermissionSetOverrides(new List<SObject>());
            for (
                SObject row : SecurityLivePostureService.testHighRiskProfileRows
            ) {
                row.put('PermissionsViewAllData', true);
            }
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard expectedHighRiskCard = findCard(
                baseline,
                'live.identity.high_risk_permission_users_now'
            );
            System.assertEquals(true, expectedHighRiskCard.isAvailable);
            System.assert(
                expectedHighRiskCard.countValue > 0,
                'The fixture must contain positive Profile-only evidence.'
            );

            SecurityLivePostureService.testHighRiskPermissionSetFieldsUnavailable = true;
            SecurityLivePostureService.testHighRiskPermissionSetRemainingRowsOverride = 0;
            SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>{
                null
            };
            Integer queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse profileOnly = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                0,
                Limits.getQueries() - queriesBefore,
                'Undiscovered PermissionSet fields must skip PermissionSet and assignment acquisition.'
            );
            assertCardsEquivalent(
                expectedHighRiskCard,
                findCard(
                    profileOnly,
                    'live.identity.high_risk_permission_users_now'
                ),
                'Optional PermissionSet fields must not invalidate complete Profile evidence.'
            );
            assertCardsEquivalent(
                findCard(baseline, 'live.api.api_enabled_users_now'),
                findCard(profileOnly, 'live.api.api_enabled_users_now'),
                'PermissionSet field availability must not affect API Access.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiPermissionSetProbeNeverExceedsRemainingRows() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer liveRemainingRows = Math.max(
                0,
                Limits.getLimitQueryRows() - Limits.getQueryRows()
            );

            for (Integer simulatedRemainingRows : new List<Integer>{
                0,
                1,
                2,
                Limits.getLimitQueryRows()
            }) {
                SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride = simulatedRemainingRows;
                Integer remainingRows = SecurityLivePostureService.getApiPermissionSetRemainingRows();
                Integer payloadLimit = SecurityLivePostureService.calculateApiPermissionSetPayloadLimit(
                    remainingRows
                );

                System.assertEquals(
                    Math.min(liveRemainingRows, simulatedRemainingRows),
                    remainingRows,
                    'The test seam must not increase live transaction headroom.'
                );
                if (remainingRows == 0) {
                    System.assertEquals(0, payloadLimit);
                } else {
                    System.assert(
                        payloadLimit + 1 <= remainingRows,
                        'The PermissionSet N+1 probe must fit the remaining query-row budget.'
                    );
                }
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiPermissionSetSmallAndZeroPopulationsRemainComplete() {
        try {
            seedEmptyOverrides();
            seedApiActiveUserFixture();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride = 2;
            SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>{
                buildApiPermissionSetRow()
            };
            SecurityLivePostureService.LivePostureResponse smallPopulationResponse = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard smallPopulationCard = findCard(
                smallPopulationResponse,
                'live.api.api_enabled_users_now'
            );
            System.assertEquals(true, smallPopulationCard.isAvailable);
            System.assertNotEquals('Unavailable', smallPopulationCard.displayValue);

            seedEmptyOverrides();
            seedApiActiveUserFixture();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride = 1;
            SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>();
            SecurityLivePostureService.LivePostureResponse zeroPopulationResponse = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard zeroPopulationCard = findCard(
                zeroPopulationResponse,
                'live.api.api_enabled_users_now'
            );
            System.assertEquals(true, zeroPopulationCard.isAvailable);
            System.assertNotEquals('Unavailable', zeroPopulationCard.displayValue);
            assertCardsEquivalent(
                smallPopulationCard,
                zeroPopulationCard,
                'A complete unassigned small PermissionSet population and a complete zero population must preserve API output.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiPermissionSetTruncationFailsOnlyApiCardClosed() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride = 1;
            SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>{
                buildApiPermissionSetRow()
            };
            SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                buildHighRiskPermissionSnapshot(
                    createSyntheticUserId(912),
                    new Set<String>{ 'Manage Users' }
                )
            };

            Integer queriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            Integer queriesUsed = Limits.getQueries() - queriesBefore;
            SecurityLivePostureService.LivePostureCard apiCard = findCard(
                response,
                'live.api.api_enabled_users_now'
            );
            SecurityLivePostureService.LivePostureCard highRiskCard = findCard(
                response,
                'live.identity.high_risk_permission_users_now'
            );

            System.assertEquals(
                2,
                queriesUsed,
                'Only the shared User and API Profile reads should run; PermissionSetAssignment must not run after PermissionSet truncation.'
            );
            System.assertEquals(false, apiCard.isAvailable);
            System.assertEquals('Unavailable', apiCard.displayValue);
            System.assertNotEquals('Ready', apiCard.status);
            System.assertEquals('Partial', response.status);
            System.assertEquals(true, highRiskCard.isAvailable);
            System.assertEquals('1', highRiskCard.displayValue);

            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride = 0;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                buildHighRiskPermissionSnapshot(
                    createSyntheticUserId(913),
                    new Set<String>{ 'Manage Users' }
                )
            };

            Integer zeroBudgetQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureResponse zeroBudgetResponse = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                2,
                Limits.getQueries() - zeroBudgetQueriesBefore,
                'No PermissionSet or PermissionSetAssignment query should run when no query-row budget remains.'
            );
            System.assertEquals(
                false,
                findCard(zeroBudgetResponse, 'live.api.api_enabled_users_now')
                    .isAvailable
            );
            System.assertEquals(
                true,
                findCard(
                        zeroBudgetResponse,
                        'live.identity.high_risk_permission_users_now'
                    )
                    .isAvailable
            );

            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(
                null,
                SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testApiPermissionSetRows
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiAssignmentProbeNeverExceedsCurrentRemainingRows() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Id currentUserId = UserInfo.getUserId();
            List<User> currentUsers = [
                SELECT Id
                FROM User
                WHERE Id = :currentUserId
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(1, currentUsers.size());
            Integer liveRemainingRows =
                Limits.getLimitQueryRows() - Limits.getQueryRows();

            for (
                Integer simulatedRemainingRows : new List<Integer>{
                    -1,
                    0,
                    1,
                    2,
                    Limits.getLimitQueryRows(),
                    Limits.getLimitQueryRows() + 1
                }
            ) {
                SecurityLivePostureService.testApiPermissionSetAssignmentRemainingRowsOverride = simulatedRemainingRows;
                Integer remainingRows = SecurityLivePostureService.getApiPermissionSetAssignmentRemainingRows();
                Integer payloadLimit = SecurityLivePostureService.calculateApiPermissionSetAssignmentPayloadLimit(
                    remainingRows
                );
                System.assertEquals(
                    Math.min(
                        liveRemainingRows,
                        Math.max(0, simulatedRemainingRows)
                    ),
                    remainingRows,
                    'The assignment seam must use current headroom and cannot increase it.'
                );
                System.assertEquals(
                    Math.min(50000, Math.max(0, remainingRows - 1)),
                    payloadLimit
                );
                if (remainingRows > 0) {
                    System.assert(
                        payloadLimit + 1 <= remainingRows,
                        'The assignment N+1 probe must fit current remaining query rows.'
                    );
                }
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiAssignmentCompletePopulationPreservesNameAggregation() {
        try {
            Id firstUserId = createSyntheticUserId(914);
            Id secondUserId = createSyntheticUserId(915);
            seedApiPermissionSetAssignmentOverrides(
                4,
                new List<PermissionSetAssignment>{
                    buildApiPermissionSetAssignmentRow(firstUserId),
                    buildApiPermissionSetAssignmentRow(secondUserId),
                    buildApiPermissionSetAssignmentRow(firstUserId)
                }
            );
            Integer queriesBefore = Limits.getQueries();
            Map<Id, List<String>> namesByUserId = SecurityLivePostureService.getApiPermissionSetNamesByUserId(
                new Set<Id>{ firstUserId, secondUserId }
            );
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
            System.assertEquals(2, namesByUserId.size());
            System.assertEquals(
                new List<String>{
                    'Synthetic API Access',
                    'Synthetic API Access'
                },
                namesByUserId.get(firstUserId),
                'Existing list aggregation must be preserved.'
            );
            System.assertEquals(
                new List<String>{ 'Synthetic API Access' },
                namesByUserId.get(secondUserId)
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiAssignmentSmallAndZeroPopulationsPreserveCardOutput() {
        try {
            List<PermissionSetAssignment> rows = new List<PermissionSetAssignment>{
                buildApiPermissionSetAssignmentRow(UserInfo.getUserId())
            };
            seedApiPermissionSetAssignmentOverrides(null, rows);
            seedApiActiveUserFixture();
            SecurityLivePostureService.LivePostureCard roomyCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.api.api_enabled_users_now'
            );
            System.assertEquals(true, roomyCard.isAvailable);
            System.assert(roomyCard.countValue > 0);

            seedApiPermissionSetAssignmentOverrides(2, rows);
            seedApiActiveUserFixture();
            SecurityLivePostureService.LivePostureCard smallCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.api.api_enabled_users_now'
            );
            assertCardsEquivalent(
                roomyCard,
                smallCard,
                'A complete assignment payload must preserve all API card output.'
            );

            seedEmptyOverrides();
            seedApiActiveUserFixture();
            SecurityLivePostureService.testApiAccessSnapshots = null;
            SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride = 1;
            SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>();
            SecurityLivePostureService.LivePostureCard noPermissionSetsCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.api.api_enabled_users_now'
            );

            // The synthetic PermissionSet ID has no persisted assignments: exercise the real one-row query.
            seedApiPermissionSetAssignmentOverrides(1, null);
            seedApiActiveUserFixture();
            Integer emptyQueriesBefore = Limits.getQueries();
            SecurityLivePostureService.LivePostureCard emptyAssignmentsCard = findCard(
                SecurityLivePostureService.getLivePosture(),
                'live.api.api_enabled_users_now'
            );
            System.assertEquals(
                1,
                Limits.getQueries() - emptyQueriesBefore,
                'Complete empty assignments should use only the real one-row assignment query; User and Profile evidence is fixed by the fixture.'
            );
            System.assertEquals(true, emptyAssignmentsCard.isAvailable);
            assertCardsEquivalent(
                noPermissionSetsCard,
                emptyAssignmentsCard,
                'With one row of headroom, zero returned assignments remain a complete empty result.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiAssignmentTruncationAndZeroHeadroomFailOnlyApiClosed() {
        try {
            PermissionSetAssignment positiveRow = buildApiPermissionSetAssignmentRow(
                UserInfo.getUserId()
            );
            for (Integer remainingRows : new List<Integer>{ 0, 1, 2 }) {
                List<PermissionSetAssignment> rows = remainingRows == 0
                    ? null
                    : (remainingRows == 1
                          ? new List<PermissionSetAssignment>{ positiveRow }
                          : new List<PermissionSetAssignment>{
                                positiveRow,
                                null,
                                positiveRow
                            });
                seedApiPermissionSetAssignmentOverrides(remainingRows, rows);
                SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                    buildHighRiskPermissionSnapshot(
                        createSyntheticUserId(916),
                        new Set<String>{ 'Manage Users' }
                    )
                };
                Integer queriesBefore = Limits.getQueries();
                SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
                System.assertEquals(
                    2,
                    Limits.getQueries() - queriesBefore,
                    'Only User and Profile should query; zero headroom must fail before the real assignment query.'
                );
                SecurityLivePostureService.LivePostureCard apiCard = findCard(
                    response,
                    'live.api.api_enabled_users_now'
                );
                System.assertEquals(false, apiCard.isAvailable);
                System.assertEquals('Unavailable', apiCard.displayValue);
                System.assertNotEquals('Ready', apiCard.status);
                System.assertEquals(
                    null,
                    apiCard.countValue,
                    'Incomplete evidence must never become zero.'
                );
                System.assertEquals(false, apiCard.isClickable);
                System.assertEquals(
                    0,
                    apiCard.detailRows.size(),
                    'Partial assignment names must not escape.'
                );
                System.assertEquals('Partial', response.status);
                SecurityLivePostureService.LivePostureCard highRiskCard = findCard(
                    response,
                    'live.identity.high_risk_permission_users_now'
                );
                System.assertEquals(true, highRiskCard.isAvailable);
                System.assertEquals('1', highRiskCard.displayValue);
            }

            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(
                null,
                SecurityLivePostureService.testApiPermissionSetAssignmentRemainingRowsOverride
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testApiPermissionSetAssignmentRows
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testApiPermissionSetRows
            );
            System.assertEquals(
                Limits.getLimitQueryRows() - Limits.getQueryRows(),
                SecurityLivePostureService.getApiPermissionSetAssignmentRemainingRows()
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void apiAssignmentTruncationStopsBeforeNameProcessing() {
        try {
            Id userId = createSyntheticUserId(917);
            // A null payload row would fail aggregation if processed before completeness is checked.
            // The third row is beyond the two-row safe probe.
            seedApiPermissionSetAssignmentOverrides(
                2,
                new List<PermissionSetAssignment>{
                    null,
                    buildApiPermissionSetAssignmentRow(userId),
                    null
                }
            );
            Boolean failedClosed = false;
            try {
                SecurityLivePostureService.getApiPermissionSetNamesByUserId(
                    new Set<Id>{ userId }
                );
            } catch (Exception ex) {
                failedClosed = true;
                System.assertEquals(
                    'API access permission set assignment source exceeded safe query capacity.',
                    ex.getMessage(),
                    'Completeness must fail before any assignment name is processed.'
                );
            }
            System.assertEquals(
                true,
                failedClosed,
                'A truncated population must never return partial names.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminTailHeadroomRecalculatesAndOverridesReset() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            Integer initialRows =
                Limits.getLimitQueryRows() - Limits.getQueryRows();
            System.assertEquals(
                initialRows,
                SecurityLivePostureService.getDelegatedAdminUserRemainingRows()
            );
            System.assertEquals(
                initialRows,
                SecurityLivePostureService.getDelegatedAdminUserLoginRemainingRows()
            );

            Id currentUserId = UserInfo.getUserId();
            SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = 1;
            Integer queriesBefore = Limits.getQueries();
            Map<Id, User> users = SecurityLivePostureService.getDelegatedAdminUsersById(
                new Set<Id>{ currentUserId }
            );
            System.assertEquals(1, Limits.getQueries() - queriesBefore);
            System.assertEquals(new Set<Id>{ currentUserId }, users.keySet());
            System.assertEquals(
                initialRows - 1,
                SecurityLivePostureService.getDelegatedAdminUserLoginRemainingRows()
            );

            for (
                Integer rows : new List<Integer>{
                    -1,
                    0,
                    1,
                    2,
                    Limits.getLimitQueryRows() + 1
                }
            ) {
                SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = rows;
                SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = rows;
                Integer expected = Math.min(initialRows - 1, Math.max(0, rows));
                System.assertEquals(
                    expected,
                    SecurityLivePostureService.getDelegatedAdminUserRemainingRows()
                );
                System.assertEquals(
                    expected,
                    SecurityLivePostureService.getDelegatedAdminUserLoginRemainingRows()
                );
            }

            SecurityLivePostureService.testDelegatedAdminUserRows = users.values();
            SecurityLivePostureService.testDelegatedAdminUserLoginRows = new List<UserLogin>{
                buildDelegatedAdminLoginRow(currentUserId, false)
            };
            SecurityLivePostureService.resetTestOverrides();
            System.assertEquals(
                null,
                SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testDelegatedAdminUserRows
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.testDelegatedAdminUserLoginRows
            );
            System.assertEquals(
                initialRows - 1,
                SecurityLivePostureService.getDelegatedAdminUserRemainingRows()
            );
            System.assertEquals(
                initialRows - 1,
                SecurityLivePostureService.getDelegatedAdminUserLoginRemainingRows()
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminEmptyOrGroupOnlyMembershipSkipsTailQueries() {
        try {
            for (Id memberId : new List<Id>{ null, createSyntheticId('00G') }) {
                seedEmptyOverrides();
                SecurityLivePostureService.testDelegatedAdminMemberSnapshots = null;
                SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = 0;
                SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = 0;
                Test.setMock(
                    HttpCalloutMock.class,
                    new DelegatedAdminLivePostureMock(memberId)
                );
                Integer queriesBefore = Limits.getQueries();
                SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
                System.assertEquals(0, Limits.getQueries() - queriesBefore);
                SecurityLivePostureService.LivePostureCard card = findCard(
                    response,
                    'live.identity.delegated_admin_active_now'
                );
                System.assertEquals(true, card.isAvailable);
                System.assertEquals('0', card.displayValue);
                System.assertEquals(0, card.detailRows.size());
                System.assertEquals('Ready', response.status);
                assertOnlyCertificateAdvisory(response);
            }

            SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = 1;
            Integer queriesBefore = Limits.getQueries();
            System.assertEquals(
                0,
                SecurityLivePostureService.getFrozenStatusByUserId(
                        new Set<Id>()
                    )
                    .size()
            );
            System.assertEquals(
                0,
                SecurityLivePostureService.getDelegatedAdminUsersById(
                        new Set<Id>()
                    )
                    .size()
            );
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminUserInsufficientHeadroomStopsBeforeSoql() {
        try {
            Id userId = createSyntheticUserId(910);
            seedDelegatedAdminTailOverrides(userId);
            SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = 0;
            SecurityLivePostureService.testDelegatedAdminUserRows = null;
            SecurityLivePostureService.testDelegatedAdminUserLoginRows = null;
            Integer queriesBefore = Limits.getQueries();
            assertDelegatedAdminTailUnavailable(
                SecurityLivePostureService.getLivePosture()
            );
            System.assertEquals(0, Limits.getQueries() - queriesBefore);

            SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = 1;
            String failure;
            try {
                SecurityLivePostureService.getDelegatedAdminUsersById(
                    new Set<Id>{ userId, createSyntheticUserId(911) }
                );
            } catch (Exception ex) {
                failure = ex.getMessage();
            }
            System.assertEquals(
                'Delegated admin user source is unavailable.',
                failure
            );
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminExactUserCapacityPreservesFalseAndTrueLoginValues() {
        try {
            Id userId = createSyntheticUserId(912);
            Id frozenUserId = createSyntheticUserId(913);
            seedDelegatedAdminTailOverrides(userId);
            SecurityLivePostureService.testDelegatedAdminUserRows.add(
                buildDelegatedAdminUserRow(frozenUserId)
            );
            SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = 2;
            Set<Id> userIds = new Set<Id>{ userId, frozenUserId };
            System.assertEquals(
                userIds,
                SecurityLivePostureService.getDelegatedAdminUsersById(userIds)
                    .keySet()
            );
            SecurityLivePostureService.testDelegatedAdminUserLoginRows.add(
                buildDelegatedAdminLoginRow(frozenUserId, true)
            );
            SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = 3;
            Map<Id, Boolean> frozenById = SecurityLivePostureService.getFrozenStatusByUserId(
                userIds
            );
            System.assertEquals(userIds, frozenById.keySet());
            System.assertEquals(false, frozenById.get(userId));
            System.assertEquals(true, frozenById.get(frozenUserId));

            for (Boolean isFrozen : new List<Boolean>{ false, true }) {
                seedDelegatedAdminTailOverrides(userId);
                SecurityLivePostureService.testDelegatedAdminUserLoginRows = new List<UserLogin>{
                    buildDelegatedAdminLoginRow(userId, isFrozen)
                };
                Integer queriesBefore = Limits.getQueries();
                SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
                System.assertEquals(0, Limits.getQueries() - queriesBefore);
                SecurityLivePostureService.LivePostureCard card = findCard(
                    response,
                    'live.identity.delegated_admin_active_now'
                );
                System.assertEquals(true, card.isAvailable);
                System.assertEquals(isFrozen ? '0' : '1', card.displayValue);
                System.assertEquals(isFrozen ? 0 : 1, card.detailRows.size());
                System.assertEquals(!isFrozen, card.isClickable);
                if (!isFrozen) {
                    System.assertEquals(
                        'Delegated Administrator',
                        card.detailRows[0].title
                    );
                    System.assertEquals(
                        'delegated.admin@example.test',
                        card.detailRows[0].detail
                    );
                }
                System.assertEquals('Ready', response.status);
                System.assertEquals(
                    new List<String>{
                        'Certificate expiry is day-based in the current Tooling API surface and is rounded to today/tomorrow.'
                    },
                    response.warnings,
                    'Only the certificate date-precision advisory is expected; delegated admin adds no summary warning.'
                );
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminMissingUnrelatedOrDuplicateUsersFailBeforeLogin() {
        try {
            Id userId = createSyntheticUserId(914);
            User expectedUser = buildDelegatedAdminUserRow(userId);
            User unrelatedUser = buildDelegatedAdminUserRow(
                createSyntheticUserId(915)
            );
            for (
                List<User> rows : new List<List<User>>{
                    new List<User>(),
                    new List<User>{ unrelatedUser },
                    new List<User>{ expectedUser, unrelatedUser },
                    new List<User>{ expectedUser, expectedUser },
                    new List<User>{ buildDelegatedAdminUserRow(null) },
                    new List<User>{ null }
                }
            ) {
                seedDelegatedAdminTailOverrides(userId);
                SecurityLivePostureService.testDelegatedAdminUserRows = rows;
                SecurityLivePostureService.testDelegatedAdminUserLoginRows = null;
                Integer queriesBefore = Limits.getQueries();
                String failure;
                try {
                    SecurityLivePostureService.getDelegatedAdminUsersById(
                        new Set<Id>{ userId }
                    );
                } catch (Exception ex) {
                    failure = ex.getMessage();
                }
                System.assertEquals(
                    'Delegated admin user source is incomplete.',
                    failure
                );
                assertDelegatedAdminTailUnavailable(
                    SecurityLivePostureService.getLivePosture()
                );
                System.assertEquals(
                    0,
                    Limits.getQueries() - queriesBefore,
                    'Incomplete Users must stop before UserLogin SOQL.'
                );
            }
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminLoginZeroHeadroomStopsBeforeSoql() {
        try {
            Id userId = createSyntheticUserId(916);
            seedDelegatedAdminTailOverrides(userId);
            SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = 0;
            SecurityLivePostureService.testDelegatedAdminUserLoginRows = null;
            Integer queriesBefore = Limits.getQueries();
            assertDelegatedAdminLoginRejected(
                userId,
                'Delegated admin login source is unavailable.'
            );
            assertDelegatedAdminTailUnavailable(
                SecurityLivePostureService.getLivePosture()
            );
            System.assertEquals(0, Limits.getQueries() - queriesBefore);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminLoginOneRowDistinguishesMissingAndTruncated() {
        try {
            Id userId = createSyntheticUserId(917);
            seedDelegatedAdminTailOverrides(userId);
            SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = 1;
            SecurityLivePostureService.testDelegatedAdminUserLoginRows = new List<UserLogin>();
            assertDelegatedAdminLoginRejected(
                userId,
                'Delegated admin login source is incomplete.'
            );
            assertDelegatedAdminTailUnavailable(
                SecurityLivePostureService.getLivePosture()
            );

            SecurityLivePostureService.testDelegatedAdminUserLoginRows.add(
                buildDelegatedAdminLoginRow(userId, false)
            );
            assertDelegatedAdminLoginRejected(
                userId,
                'Delegated admin login source exceeded safe query capacity.'
            );
            assertDelegatedAdminTailUnavailable(
                SecurityLivePostureService.getLivePosture()
            );

            SecurityLivePostureService.testDelegatedAdminUserLoginRows = null;
            Integer queriesBefore = Limits.getQueries();
            assertDelegatedAdminLoginRejected(
                userId,
                'Delegated admin login source is incomplete.'
            );
            System.assertEquals(
                1,
                Limits.getQueries() - queriesBefore,
                'The real one-row probe must run and reject missing evidence.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminLoginProbeFailsBeforeAggregation() {
        try {
            Id userId = createSyntheticUserId(918);
            seedDelegatedAdminTailOverrides(userId);
            SecurityLivePostureService.testDelegatedAdminUserLoginRows = new List<UserLogin>{
                buildDelegatedAdminLoginRow(userId, false),
                null,
                null
            };
            assertDelegatedAdminLoginRejected(
                userId,
                'Delegated admin login source exceeded safe query capacity.'
            );
            assertDelegatedAdminTailUnavailable(
                SecurityLivePostureService.getLivePosture()
            );
            System.assertEquals(
                3,
                SecurityLivePostureService.testDelegatedAdminUserLoginRows.size(),
                'Clipping must not mutate the fixture.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminLoginRequiresCompleteUniqueNonNullEvidence() {
        try {
            Id userId = createSyntheticUserId(919);
            UserLogin expectedLogin = buildDelegatedAdminLoginRow(
                userId,
                false
            );
            UserLogin unrelatedLogin = buildDelegatedAdminLoginRow(
                createSyntheticUserId(920),
                false
            );
            // Salesforce materialises null read-only UserLogin.IsFrozen as false in this fixture seam.
            for (
                List<UserLogin> rows : new List<List<UserLogin>>{
                    new List<UserLogin>(),
                    new List<UserLogin>{ expectedLogin, expectedLogin },
                    new List<UserLogin>{ unrelatedLogin },
                    new List<UserLogin>{ expectedLogin, unrelatedLogin },
                    new List<UserLogin>{
                        buildDelegatedAdminLoginRow(null, false)
                    },
                    new List<UserLogin>{ null }
                }
            ) {
                seedDelegatedAdminTailOverrides(userId);
                SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = 3;
                SecurityLivePostureService.testDelegatedAdminUserLoginRows = rows;
                Integer queriesBefore = Limits.getQueries();
                assertDelegatedAdminLoginRejected(
                    userId,
                    'Delegated admin login source is incomplete.'
                );
                assertDelegatedAdminTailUnavailable(
                    SecurityLivePostureService.getLivePosture()
                );
                System.assertEquals(0, Limits.getQueries() - queriesBefore);
            }

            seedDelegatedAdminTailOverrides(userId);
            String failure;
            try {
                SecurityLivePostureService.getFrozenStatusByUserId(
                    new Set<Id>{ userId, createSyntheticUserId(920) }
                );
            } catch (Exception ex) {
                failure = ex.getMessage();
            }
            System.assertEquals(
                'Delegated admin login source is incomplete.',
                failure,
                'A valid retained row cannot hide another missing user.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminTailFailuresPreserveApiHighRiskAndOverallStatus() {
        try {
            Id userId = createSyntheticUserId(921);
            seedDelegatedAdminTailOverrides(userId);
            SecurityLivePostureService.LivePostureResponse baseline = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                true,
                findCard(baseline, 'live.api.api_enabled_users_now').isAvailable
            );
            System.assertEquals(
                true,
                findCard(
                        baseline,
                        'live.identity.high_risk_permission_users_now'
                    )
                    .isAvailable
            );
            System.assertEquals('Ready', baseline.status);
            for (Integer scenario = 0; scenario < 5; scenario++) {
                SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = scenario ==
                    0
                    ? 0
                    : 1;
                SecurityLivePostureService.testDelegatedAdminUserRows = scenario ==
                    1
                    ? new List<User>()
                    : new List<User>{ buildDelegatedAdminUserRow(userId) };
                SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = scenario ==
                    2
                    ? 0
                    : (scenario == 3 ? 1 : 2);
                SecurityLivePostureService.testDelegatedAdminUserLoginRows = scenario ==
                    4
                    ? new List<UserLogin>()
                    : new List<UserLogin>{
                          buildDelegatedAdminLoginRow(userId, false)
                      };
                SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
                assertDelegatedAdminTailUnavailable(response);
                for (
                    SecurityLivePostureService.LivePostureCard card : baseline.cards
                ) {
                    if (
                        card.key != 'live.identity.delegated_admin_active_now'
                    ) {
                        assertCardsEquivalent(
                            card,
                            findCard(response, card.key),
                            'Delegated Admin failure must preserve ' + card.key
                        );
                    }
                }
                System.assertEquals(baseline.status, response.status);
                System.assertEquals(baseline.warnings, response.warnings);
            }

            seedDelegatedAdminTailOverrides(userId);
            SecurityLivePostureService.forcedUnavailableSources.add('sessions');
            baseline = SecurityLivePostureService.getLivePosture();
            System.assertEquals('Partial', baseline.status);
            SecurityLivePostureService.testDelegatedAdminUserLoginRows.clear();
            SecurityLivePostureService.LivePostureResponse partial = SecurityLivePostureService.getLivePosture();
            System.assertEquals(
                false,
                findCard(partial, 'live.identity.delegated_admin_active_now')
                    .isAvailable
            );
            System.assertEquals(baseline.status, partial.status);
            System.assertEquals(baseline.warnings, partial.warnings);
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminLiveTilePreservesZeroPositiveDetailsAndUnavailable() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.LivePostureResponse zeroResponse = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard zeroCard = findCard(
                zeroResponse,
                'live.identity.delegated_admin_active_now'
            );
            System.assertEquals('0', zeroCard.displayValue);
            System.assertEquals(true, zeroCard.isAvailable);
            System.assertEquals(null, zeroCard.warning);

            SecurityLivePostureService.DelegatedAdminMemberSnapshot member = new SecurityLivePostureService.DelegatedAdminMemberSnapshot();
            member.userId = createSyntheticUserId(989);
            member.name = 'Support Administrator';
            member.username = 'support-admin@example.test';
            member.isActive = true;
            member.isFrozen = false;
            SecurityLivePostureService.testDelegatedAdminMemberSnapshots = new List<SecurityLivePostureService.DelegatedAdminMemberSnapshot>{
                member
            };
            SecurityLivePostureService.LivePostureResponse positiveResponse = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard positiveCard = findCard(
                positiveResponse,
                'live.identity.delegated_admin_active_now'
            );
            System.assertEquals('1', positiveCard.displayValue);
            System.assertEquals(true, positiveCard.isAvailable);
            System.assertEquals(1, positiveCard.detailRows.size());
            System.assertEquals('Active', positiveCard.detailRows[0].status);
            System.assertEquals(
                'support-admin@example.test',
                positiveCard.detailRows[0].detail
            );
            System.assertEquals(
                'Delegated admin',
                positiveCard.detailRows[0].type
            );

            SecurityLivePostureService.forcedUnavailableSources.add(
                'delegatedAdmin'
            );
            SecurityLivePostureService.LivePostureResponse unavailableResponse = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard unavailableCard = findCard(
                unavailableResponse,
                'live.identity.delegated_admin_active_now'
            );
            System.assertEquals(false, unavailableCard.isAvailable);
            System.assertEquals('Unavailable', unavailableCard.displayValue);
            System.assert(
                !unavailableResponse.warnings.contains(
                    'Live delegated admin posture is temporarily unavailable.'
                ),
                'Delegated Admin availability is shown within its tile, not in the yellow summary.'
            );
            System.assertEquals(
                'Ready',
                unavailableResponse.status,
                'Delegated Admin availability does not change the overall live posture state.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminLiveTileUsesToolingMembersAndIgnoresGroups() {
        User operatorUser = SecurityObservatoryTestAccess.createAdminUser(
            'livetool'
        );
        System.runAs(operatorUser) {
            seedEmptyOverrides();
            SecurityLivePostureService.testDelegatedAdminMemberSnapshots = null;
            Test.setMock(
                HttpCalloutMock.class,
                new DelegatedAdminLivePostureMock(operatorUser.Id)
            );

            Test.startTest();
            SecurityLivePostureService.LivePostureResponse response =
                SecurityLivePostureService.getLivePosture();
            Test.stopTest();

            SecurityLivePostureService.LivePostureCard card = findCard(
                response,
                'live.identity.delegated_admin_active_now'
            );
            System.assertEquals(true, card.isAvailable);
            System.assertEquals('1', card.displayValue);
            System.assertEquals(1, card.detailRows.size());
            System.assertEquals(
                operatorUser.Username,
                card.detailRows[0].detail
            );
            System.assert(
                !card.detailRows[0].detail.contains(String.valueOf(operatorUser.Id)),
                'The live card must not expose source identifiers.'
            );
        }
        SecurityLivePostureService.resetTestOverrides();
    }

    @IsTest
    static void delegatedAdminLiveTileTreatsSuccessfulEmptyToolingAsZero() {
        seedEmptyOverrides();
        SecurityLivePostureService.testDelegatedAdminMemberSnapshots = null;
        Test.setMock(
            HttpCalloutMock.class,
            new DelegatedAdminLivePostureMock(null)
        );

        Test.startTest();
        SecurityLivePostureService.LivePostureResponse response =
            SecurityLivePostureService.getLivePosture();
        Test.stopTest();

        SecurityLivePostureService.LivePostureCard card = findCard(
            response,
            'live.identity.delegated_admin_active_now'
        );
        System.assertEquals(true, card.isAvailable);
        System.assertEquals('0', card.displayValue);
        System.assertEquals(null, card.warning);
        SecurityLivePostureService.resetTestOverrides();
    }

    @IsTest
    static void delegatedAdminToolingFailureIsUnavailableWithoutGlobalWarning() {
        seedEmptyOverrides();
        SecurityLivePostureService.testDelegatedAdminMemberSnapshots = null;
        Test.setMock(
            HttpCalloutMock.class,
            new DelegatedAdminLivePostureMock(null, 403)
        );

        Test.startTest();
        SecurityLivePostureService.LivePostureResponse response =
            SecurityLivePostureService.getLivePosture();
        Test.stopTest();

        SecurityLivePostureService.LivePostureCard card = findCard(
            response,
            'live.identity.delegated_admin_active_now'
        );
        System.assertEquals(false, card.isAvailable);
        System.assertEquals('Unavailable', card.displayValue);
        System.assertEquals(
            'Ready',
            response.status,
            'Delegated Admin source unavailability must not degrade global live posture.'
        );
        System.assert(
            !response.warnings.contains(
                'Live delegated admin posture is temporarily unavailable.'
            )
        );
        SecurityLivePostureService.resetTestOverrides();
    }

    @IsTest
    static void serviceReturnsDtoWithoutPersistingRecords() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testSessionSnapshots = new List<SecurityLivePostureService.SessionSnapshot>{
                buildSessionSnapshot(
                    UserInfo.getUserId(),
                    true,
                    'Standard User',
                    true
                ),
                buildSessionSnapshot(
                    UserInfo.getUserId(),
                    true,
                    'System Administrator',
                    true
                ),
                buildSessionSnapshot(
                    createSyntheticId('005'),
                    false,
                    'Standard User',
                    true
                ),
                buildSessionSnapshot(
                    createSyntheticId('005'),
                    true,
                    'System Administrator',
                    false
                )
            };
            SecurityLivePostureService.testUserStatusSnapshots = new List<SecurityLivePostureService.UserStatusSnapshot>{
                buildUserStatusSnapshot(
                    createSyntheticId('005'),
                    true,
                    false,
                    true
                ),
                buildUserStatusSnapshot(
                    createSyntheticId('005'),
                    false,
                    true,
                    true
                ),
                buildUserStatusSnapshot(
                    createSyntheticId('005'),
                    false,
                    false,
                    true
                )
            };
            SecurityLivePostureService.testLoginSnapshots = new List<SecurityLivePostureService.LoginSnapshot>{
                buildLoginSnapshot(System.now().addHours(-2), 'Failed'),
                buildLoginSnapshot(System.now().addHours(-1), 'Success'),
                buildLoginSnapshot(System.now().addDays(-2), 'Failed')
            };
            SecurityLivePostureService.testAuditSnapshots = new List<SecurityLivePostureService.AuditSnapshot>{
                buildAuditSnapshot(
                    System.now().addHours(-3),
                    'Updated Permission Set',
                    'Changed Manage Users access',
                    'Security'
                ),
                buildAuditSnapshot(
                    System.now().addDays(-2),
                    'Updated Profile',
                    'Old profile change',
                    'Security'
                ),
                buildAuditSnapshot(
                    System.now().addHours(-1),
                    'Viewed Setup Page',
                    'General setup navigation',
                    'Setup'
                )
            };
            SecurityLivePostureService.testCertificateDataOverride = buildCertificateData(
                new List<Date>{
                    Date.today(),
                    Date.today().addDays(-1),
                    Date.today().addDays(10)
                },
                false
            );
            SecurityLivePostureService.testLicenceSnapshots = new List<SecurityLivePostureService.LicenceCapacitySnapshot>{
                buildLicenceSnapshot(
                    'Salesforce User License',
                    'Platform',
                    10,
                    10
                ),
                buildLicenceSnapshot(
                    'Permission Set License',
                    'Service Cloud',
                    100,
                    95
                ),
                buildLicenceSnapshot(
                    'Package License',
                    'Healthy Package',
                    100,
                    50
                )
            };
            SecurityLivePostureService.testApiAccessSnapshots = new List<SecurityLivePostureService.ApiAccessSnapshot>{
                buildApiAccessSnapshot(
                    createSyntheticId('005'),
                    'admin.user@example.test',
                    'Admin User',
                    'System Administrator',
                    'Standard',
                    System.now().addDays(-1)
                ),
                buildApiAccessSnapshot(
                    createSyntheticId('005'),
                    'integration.user@example.test',
                    'Integration User',
                    'API Only',
                    'Standard',
                    System.now().addDays(-1)
                ),
                buildApiAccessSnapshot(
                    createSyntheticId('005'),
                    'stale.user@example.test',
                    'Stale User',
                    'Standard User',
                    'Standard',
                    System.now().addDays(-120)
                )
            };
            SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                buildHighRiskPermissionSnapshot(
                    createSyntheticUserId(201),
                    new Set<String>{ 'Manage Users' }
                ),
                buildHighRiskPermissionSnapshot(
                    createSyntheticUserId(202),
                    new Set<String>{ 'Modify All Data' }
                )
            };
            ObservatoryRowCounts rowsBefore = countObservatoryRows();
            Integer dmlBefore = Limits.getDmlStatements();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            Integer dmlAfter = Limits.getDmlStatements();
            ObservatoryRowCounts rowsAfter = countObservatoryRows();

            System.assertEquals(
                dmlBefore,
                dmlAfter,
                'Live posture must not perform DML.'
            );
            assertNoObservatoryRowsInserted(rowsBefore, rowsAfter);
            System.assertEquals('Ready', response.status);
            System.assertEquals(true, response.supportsExport);
            System.assertEquals(13, response.cards.size());
            System.assertEquals(
                3,
                Integer.valueOf(
                    findCard(response, 'live.sessions.active_now').displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.sessions.admin_now').displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.sessions.inactive_user_now')
                        .displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.users.frozen_now').displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.users.locked_now').displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.logins.failed_24h').displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.setup.sensitive_changes_24h')
                        .displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.certificates.expiring_24h')
                        .displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.certificates.expired_today')
                        .displayValue
                )
            );
            System.assertEquals(
                2,
                Integer.valueOf(
                    findCard(response, 'live.licences.pressure_now')
                        .displayValue
                )
            );
            System.assertEquals(
                3,
                Integer.valueOf(
                    findCard(response, 'live.api.api_enabled_users_now')
                        .displayValue
                )
            );
            System.assertEquals(
                2,
                Integer.valueOf(
                    findCard(
                            response,
                            'live.identity.high_risk_permission_users_now'
                        )
                        .displayValue
                )
            );
            System.assertEquals(
                true,
                hasCard(response, 'live.identity.delegated_admin_active_now')
            );
            System.assertEquals(
                false,
                hasCard(response, 'live.identity.login_access_granted_now')
            );
            System.assertEquals(
                false,
                response.warnings.contains(
                    'Live delegated admin posture is temporarily unavailable.'
                )
            );
            System.assertEquals(
                false,
                response.warnings.contains(
                    'Live login access posture is temporarily unavailable.'
                )
            );
            System.assertEquals(
                true,
                findCard(response, 'live.sessions.active_now').supportsDetail
            );
            System.assertEquals(
                3,
                findCard(response, 'live.sessions.active_now').detailRows.size()
            );
            System.assertEquals(
                true,
                findCard(response, 'live.licences.pressure_now').supportsDetail
            );
            System.assertEquals(
                true,
                findCard(
                        response,
                        'live.identity.high_risk_permission_users_now'
                    )
                    .supportsDetail
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminUnavailableCardIsExcludedFromWarningSummary() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.forcedUnavailableSources.add(
                'delegatedAdmin'
            );

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard card = findCard(
                response,
                'live.identity.delegated_admin_active_now'
            );

            System.assertNotEquals(null, card);
            System.assertEquals('Delegated Admin Access', card.label);
            System.assertEquals(false, card.isAvailable);
            System.assertEquals(
                'Live delegated admin posture is temporarily unavailable.',
                card.warning
            );
            System.assertEquals(
                false,
                response.warnings.contains(
                    'Live delegated admin posture is temporarily unavailable.'
                ),
                'The Delegated Admin card warning must not appear in the yellow unavailable-check summary.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void delegatedAdminCardBuildsItsValueFromRetrievedSnapshots() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.DelegatedAdminMemberSnapshot snapshot = new SecurityLivePostureService.DelegatedAdminMemberSnapshot();
            snapshot.userId = createSyntheticUserId(903);
            snapshot.name = 'Delegated Administrator';
            snapshot.username = 'delegated.admin@example.test';
            snapshot.isActive = true;
            snapshot.isFrozen = false;
            SecurityLivePostureService.testDelegatedAdminMemberSnapshots = new List<SecurityLivePostureService.DelegatedAdminMemberSnapshot>{
                snapshot
            };

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard card = findCard(
                response,
                'live.identity.delegated_admin_active_now'
            );

            System.assertEquals('1', card.displayValue);
            System.assertEquals(true, card.isAvailable);
            System.assertEquals(1, card.detailRows.size());
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void zeroStateResponseIsDeterministicallyReady() {
        try {
            seedEmptyOverrides();

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();

            System.assertEquals('Ready', response.status);
            System.assertEquals(13, response.cards.size());
            System.assertEquals(
                '0',
                findCard(response, 'live.sessions.active_now').displayValue
            );
            System.assertEquals(
                '0',
                findCard(response, 'live.users.locked_now').displayValue
            );
            System.assertEquals(
                true,
                findCard(response, 'live.users.locked_now').isAvailable
            );
            System.assertEquals(
                '0',
                findCard(response, 'live.licences.pressure_now').displayValue
            );
            System.assertEquals(
                false,
                findCard(response, 'live.sessions.active_now').supportsDetail
            );
            System.assertEquals(
                false,
                findCard(response, 'live.licences.pressure_now').supportsDetail
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void unavailableSourceDoesNotBreakWholeResponse() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testSessionSnapshots = new List<SecurityLivePostureService.SessionSnapshot>{
                buildSessionSnapshot(
                    UserInfo.getUserId(),
                    true,
                    'Standard User',
                    true
                )
            };
            SecurityLivePostureService.forcedUnavailableSources.add('sessions');

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();

            System.assertEquals('Partial', response.status);
            System.assertEquals(
                false,
                findCard(response, 'live.sessions.active_now').isAvailable
            );
            System.assertEquals(
                false,
                findCard(response, 'live.sessions.active_now').supportsDetail
            );
            System.assert(
                response.warnings.contains(
                    'Live session posture is temporarily unavailable.'
                )
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void allSourcesUnavailableReturnUnavailableResponse() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.forcedUnavailableSources.addAll(
                new Set<String>{
                    'sessions',
                    'userStatus',
                    'logins',
                    'setupAudit',
                    'certificates',
                    'licences',
                    'apiAccess',
                    'highRiskPermissions'
                }
            );

            ObservatoryRowCounts rowsBefore = countObservatoryRows();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            ObservatoryRowCounts rowsAfter = countObservatoryRows();
            String responseText = JSON.serialize(response).toLowerCase();

            assertNoObservatoryRowsInserted(rowsBefore, rowsAfter);
            System.assertEquals('Unavailable', response.status);
            System.assertEquals(13, response.cards.size());
            for (
                SecurityLivePostureService.LivePostureCard card : response.cards
            ) {
                System.assertEquals(
                    false,
                    card.isAvailable,
                    'All cards should degrade to unavailable.'
                );
            }
            SecurityLivePostureService.LivePostureCard failedLogins = findCard(
                response,
                'live.logins.failed_24h'
            );
            System.assertEquals(
                'Live login posture is temporarily unavailable.',
                failedLogins.detailMessage
            );
            System.assertEquals(-1, responseText.indexOf('access_token'));
            System.assertEquals(-1, responseText.indexOf('session_id'));
            System.assertEquals(-1, responseText.indexOf('authorization'));
            System.assertEquals(-1, responseText.indexOf('private_key'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void lockedUserVisibilityCanGracefullyDegradeToPartial() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testUserStatusSnapshots = new List<SecurityLivePostureService.UserStatusSnapshot>{
                null
            };
            SecurityLivePostureService.testLockedUserSurfaceAvailableOverride = false;

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();

            System.assertEquals('Partial', response.status);
            System.assertEquals(
                false,
                findCard(response, 'live.users.locked_now').isAvailable
            );
            System.assert(
                response.warnings.contains(
                    'Locked user posture is not safely exposed in this Salesforce API surface.'
                )
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void last24HourFiltersAreAppliedWhereRelevant() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testLoginSnapshots = new List<SecurityLivePostureService.LoginSnapshot>{
                buildLoginSnapshot(System.now().addHours(-2), 'Failed'),
                buildLoginSnapshot(System.now().addHours(-3), 'Success'),
                buildLoginSnapshot(System.now().addDays(-2), 'Failed')
            };
            SecurityLivePostureService.testAuditSnapshots = new List<SecurityLivePostureService.AuditSnapshot>{
                buildAuditSnapshot(
                    System.now().addHours(-4),
                    'Updated Connected App',
                    'OAuth policy updated',
                    'Security'
                ),
                buildAuditSnapshot(
                    System.now().addDays(-3),
                    'Updated Connected App',
                    'OAuth policy updated',
                    'Security'
                )
            };

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();

            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.logins.failed_24h').displayValue
                )
            );
            System.assertEquals(
                1,
                Integer.valueOf(
                    findCard(response, 'live.setup.sensitive_changes_24h')
                        .displayValue
                )
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void certificateAndLicenceWarningsRemainPartialNotFatal() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testCertificateDataOverride = buildCertificateData(
                new List<Date>(),
                true
            );
            SecurityLivePostureService.testLicenceSnapshots = new List<SecurityLivePostureService.LicenceCapacitySnapshot>{
                null
            };
            SecurityLivePostureService.testApiAccessSnapshots = new List<SecurityLivePostureService.ApiAccessSnapshot>{
                null
            };

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();

            System.assertEquals('Partial', response.status);
            System.assertEquals(
                false,
                findCard(response, 'live.certificates.expiring_24h').isAvailable
            );
            System.assertEquals(
                false,
                findCard(response, 'live.certificates.expiring_24h')
                    .supportsDetail
            );
            System.assertEquals(
                '0',
                findCard(response, 'live.licences.pressure_now').displayValue
            );
            System.assert(
                response.warnings.contains(
                    'Live certificate posture is temporarily unavailable.'
                )
            );
            System.assert(
                response.warnings.contains(
                    'Some licence sources were not safely available and were excluded from this live summary.'
                )
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void liveWarningsAndDetailsStaySafeBoundedAndReadOnly() {
        try {
            seedEmptyOverrides();
            CertificateScanner.CertificateData certificateData = new CertificateScanner.CertificateData();
            certificateData.hadError = false;
            certificateData.certificates = new List<CertificateScanner.CertificateRecord>{
                null,
                buildCertificateRecord(
                    'Missing Expiry Certificate',
                    null,
                    'Uploaded'
                ),
                buildCertificateRecord(
                    'Expired Certificate',
                    Date.today().addDays(-1),
                    'Uploaded'
                ),
                buildCertificateRecord(
                    'Future Certificate',
                    Date.today().addDays(10),
                    'Uploaded'
                )
            };

            for (Integer i = 0; i < 105; i++) {
                certificateData.certificates.add(
                    buildCertificateRecord(
                        'Expiring Certificate ' + String.valueOf(i),
                        Date.today(),
                        'Uploaded'
                    )
                );
            }

            SecurityLivePostureService.testCertificateDataOverride = certificateData;
            SecurityLivePostureService.testLicenceSnapshots = new List<SecurityLivePostureService.LicenceCapacitySnapshot>{
                null,
                buildLicenceSnapshot(
                    'Salesforce User License',
                    'Healthy User Pool',
                    100,
                    50
                ),
                buildLicenceSnapshot(
                    'Permission Set License',
                    'Zero Total Pool',
                    0,
                    0
                ),
                buildLicenceSnapshot(
                    'Permission Set License',
                    'Low Remaining Pool',
                    10,
                    6
                ),
                buildLicenceSnapshot(
                    'Package License',
                    'Over Assigned Package',
                    2,
                    3
                )
            };
            SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                null,
                buildHighRiskPermissionSnapshot(
                    null,
                    new Set<String>{ 'Manage Users' }
                ),
                buildHighRiskPermissionSnapshot(
                    createSyntheticUserId(301),
                    new Set<String>()
                ),
                buildHighRiskPermissionSnapshot(
                    createSyntheticUserId(302),
                    new Set<String>{ 'View All Data' }
                )
            };

            SecurityLivePostureService.ApiAccessSnapshot automatedUser = buildApiAccessSnapshot(
                createSyntheticUserId(401),
                'automated.user@example.test',
                'Automated User',
                'Standard User',
                'AutomatedProcess',
                null
            );
            SecurityLivePostureService.ApiAccessSnapshot apiOnlyUser = buildApiAccessSnapshot(
                createSyntheticUserId(402),
                'api.only@example.test',
                'API Only User',
                'API Only',
                'Standard',
                System.now().addDays(-1)
            );
            SecurityLivePostureService.ApiAccessSnapshot reviewUser = buildApiAccessSnapshot(
                createSyntheticUserId(403),
                'review.user@example.test',
                'Review User',
                'Standard User',
                'Standard',
                System.now().addDays(-1)
            );
            reviewUser.permissionSetNames = new List<String>{
                'Zeta Access',
                '',
                'Alpha Access'
            };
            SecurityLivePostureService.testApiAccessSnapshots = new List<SecurityLivePostureService.ApiAccessSnapshot>{
                automatedUser,
                apiOnlyUser,
                reviewUser
            };
            ObservatoryRowCounts rowsBefore = countObservatoryRows();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            ObservatoryRowCounts rowsAfter = countObservatoryRows();

            SecurityLivePostureService.LivePostureCard expiringCard = findCard(
                response,
                'live.certificates.expiring_24h'
            );
            SecurityLivePostureService.LivePostureCard expiredCard = findCard(
                response,
                'live.certificates.expired_today'
            );
            SecurityLivePostureService.LivePostureCard licenceCard = findCard(
                response,
                'live.licences.pressure_now'
            );
            SecurityLivePostureService.LivePostureCard highRiskCard = findCard(
                response,
                'live.identity.high_risk_permission_users_now'
            );
            SecurityLivePostureService.LivePostureCard apiCard = findCard(
                response,
                'live.api.api_enabled_users_now'
            );
            String responseText = JSON.serialize(response).toLowerCase();

            assertNoObservatoryRowsInserted(rowsBefore, rowsAfter);
            System.assertEquals('Ready', response.status);
            System.assertEquals(
                105,
                Integer.valueOf(expiringCard.displayValue)
            );
            System.assertEquals(100, expiringCard.detailRows.size());
            System.assert(
                expiringCard.detailMessage.contains('first 100 safe rows')
            );
            System.assertEquals(1, Integer.valueOf(expiredCard.displayValue));
            System.assertEquals(2, Integer.valueOf(licenceCard.displayValue));
            System.assertEquals(2, licenceCard.detailRows.size());
            System.assert(
                response.warnings.contains(
                    'Some licence sources were not safely available and were excluded from this live summary.'
                )
            );
            System.assertEquals(1, Integer.valueOf(highRiskCard.displayValue));
            System.assertEquals(1, highRiskCard.detailRows.size());
            System.assertEquals(3, Integer.valueOf(apiCard.displayValue));
            System.assertEquals(3, apiCard.detailRows.size());
            System.assert(responseText.contains('alpha access'));
            System.assert(responseText.contains('zeta access'));
            System.assertEquals(
                true,
                hasCard(response, 'live.identity.delegated_admin_active_now')
            );
            System.assertEquals(
                false,
                hasCard(response, 'live.identity.login_access_granted_now')
            );
            System.assertEquals(-1, responseText.indexOf('access_token'));
            System.assertEquals(-1, responseText.indexOf('session_id'));
            System.assertEquals(-1, responseText.indexOf('private_key'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void largeCurrentSessionRowsAreCappedWithoutPersistence() {
        try {
            seedEmptyOverrides();
            for (Integer i = 0; i < 105; i++) {
                SecurityLivePostureService.testSessionSnapshots.add(
                    buildSessionSnapshot(
                        createSyntheticUserId(700 + i),
                        true,
                        'Standard User',
                        true
                    )
                );
            }

            ObservatoryRowCounts rowsBefore = countObservatoryRows();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            ObservatoryRowCounts rowsAfter = countObservatoryRows();
            SecurityLivePostureService.LivePostureCard activeSessions = findCard(
                response,
                'live.sessions.active_now'
            );

            assertNoObservatoryRowsInserted(rowsBefore, rowsAfter);
            System.assertEquals('Ready', response.status);
            System.assertEquals(
                105,
                Integer.valueOf(activeSessions.displayValue)
            );
            System.assertEquals(100, activeSessions.detailRows.size());
            System.assert(
                activeSessions.detailMessage.contains('first 100 safe rows')
            );
            System.assertEquals(
                -1,
                JSON.serialize(response).toLowerCase().indexOf('session_id')
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void realSourceFallbackStillReturnsReadOnlyDto() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            SecurityLivePostureService.testCertificateDataOverride = buildCertificateData(
                new List<Date>(),
                false
            );

            Integer dmlBefore = Limits.getDmlStatements();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            Integer dmlAfter = Limits.getDmlStatements();

            System.assertEquals(
                dmlBefore,
                dmlAfter,
                'Live posture must stay read-only on real-source fallback.'
            );
            System.assertNotEquals(null, response);
            System.assertEquals(13, response.cards.size());
            System.assert(
                new Set<String>{ 'Ready', 'Partial', 'Unavailable' }
                    .contains(response.status),
                'Response status should always be set.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }
    @IsTest
    static void apiAccessClassifiesExpectedIntegrationUsersSeparately() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testApiAccessSnapshots = new List<SecurityLivePostureService.ApiAccessSnapshot>{
                buildApiAccessSnapshot(
                    createSyntheticId('005'),
                    'automation@example.test',
                    'Automated Process',
                    'Standard User',
                    'AutomatedProcess',
                    null
                ),
                buildApiAccessSnapshot(
                    createSyntheticId('005'),
                    'api.user@example.test',
                    'API User',
                    'API User',
                    'Standard',
                    System.now().addDays(-120)
                ),
                buildApiAccessSnapshot(
                    createSyntheticId('005'),
                    'human.user@example.test',
                    'Human User',
                    'Standard User',
                    'Standard',
                    System.now().addDays(-120)
                ),
                buildApiAccessSnapshot(
                    createSyntheticUserId(401),
                    'recent.human@example.test',
                    'Recent Human User',
                    'Standard User',
                    'Standard',
                    System.now().addDays(-1)
                )
            };

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard apiCard = findCard(
                response,
                'live.api.api_enabled_users_now'
            );

            System.assertEquals('Ready', response.status);
            System.assertEquals('4', apiCard.displayValue);
            System.assertEquals('High', apiCard.severity);
            System.assertEquals(4, apiCard.detailRows.size());

            Map<String, SecurityLivePostureService.LivePostureDetailRow> rowsByTitle = new Map<String, SecurityLivePostureService.LivePostureDetailRow>();
            for (
                SecurityLivePostureService.LivePostureDetailRow row : apiCard.detailRows
            ) {
                rowsByTitle.put(row.title, row);
            }

            System.assertEquals(
                'Integration-like',
                rowsByTitle.get('Automated Process').status
            );
            System.assertEquals(
                'Info',
                rowsByTitle.get('Automated Process').risk
            );
            System.assertEquals(
                'Integration-like',
                rowsByTitle.get('API User').status
            );
            System.assertEquals('Info', rowsByTitle.get('API User').risk);
            System.assertEquals(
                'Stale login',
                rowsByTitle.get('Human User').status
            );
            System.assertEquals('High', rowsByTitle.get('Human User').risk);
            System.assertEquals(
                'Review user',
                rowsByTitle.get('Recent Human User').status
            );
            System.assertEquals(
                'Medium',
                rowsByTitle.get('Recent Human User').risk
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void noRawSensitiveValuesAreExposed() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testAuditSnapshots = new List<SecurityLivePostureService.AuditSnapshot>{
                buildAuditSnapshot(
                    System.now().addHours(-1),
                    'Updated Named Credential',
                    ('access_token=abc123 session_id=00Dsecret password=unsafe ' + // sensitive-data-scan: ignore
                    SecurityIpTestInputs.IPV4 +
                    ' ' +
                    SecurityIpTestInputs.IPV6 +
                    ' -----BEGIN CERTIFICATE-----secret-----END CERTIFICATE-----'), // sensitive-data-scan: ignore
                    'Security'
                )
            };
            SecurityLivePostureService.testCertificateDataOverride = buildCertificateData(
                new List<Date>{ Date.today() },
                false
            );

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            String combinedText = JSON.serialize(response).toLowerCase();

            System.assertEquals(-1, combinedText.indexOf('access_token'));
            System.assertEquals(-1, combinedText.indexOf('session_id'));
            System.assertEquals(-1, combinedText.indexOf('password'));
            System.assertEquals(-1, combinedText.indexOf('begin certificate'));
            System.assertEquals(-1, combinedText.indexOf('private_key'));
            System.assertEquals(-1, combinedText.indexOf('sourceip'));
            System.assertEquals(
                -1,
                combinedText.indexOf(SecurityIpTestInputs.IPV4)
            );
            System.assertEquals(
                -1,
                combinedText.indexOf(SecurityIpTestInputs.IPV6)
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void sparseSnapshotsUseSafeDefaultsAndDegradeOnlyFailedSource() {
        try {
            seedEmptyOverrides();

            SecurityLivePostureService.SessionSnapshot sparseSession = new SecurityLivePostureService.SessionSnapshot();
            sparseSession.name = 'Sparse access_' + 'token user';
            sparseSession.userActive = false;
            SecurityLivePostureService.testSessionSnapshots = new List<SecurityLivePostureService.SessionSnapshot>{
                null,
                sparseSession
            };

            SecurityLivePostureService.UserStatusSnapshot sparseStatus = new SecurityLivePostureService.UserStatusSnapshot();
            sparseStatus.userId = createSyntheticUserId(901);
            sparseStatus.username = 'status client_' + 'secret user';
            sparseStatus.isFrozen = true;
            sparseStatus.isLocked = true;
            sparseStatus.lockFieldAvailable = true;
            SecurityLivePostureService.testUserStatusSnapshots = new List<SecurityLivePostureService.UserStatusSnapshot>{
                null,
                new SecurityLivePostureService.UserStatusSnapshot(),
                sparseStatus
            };

            SecurityLivePostureService.LoginSnapshot sparseLogin = new SecurityLivePostureService.LoginSnapshot();
            sparseLogin.loginTime = System.now();
            SecurityLivePostureService.LoginSnapshot sanitisedLogin = new SecurityLivePostureService.LoginSnapshot();
            sanitisedLogin.loginTime = System.now();
            sanitisedLogin.application = 'session_' + 'id';
            sanitisedLogin.status = 'Failed';
            SecurityLivePostureService.testLoginSnapshots = new List<SecurityLivePostureService.LoginSnapshot>{
                null,
                sparseLogin,
                sanitisedLogin
            };

            CertificateScanner.CertificateData failedCertificateData = new CertificateScanner.CertificateData();
            failedCertificateData.hadError = false;
            failedCertificateData.certificates = null;
            SecurityLivePostureService.testCertificateDataOverride = failedCertificateData;

            SecurityLivePostureService.ApiAccessSnapshot sparseApiAccess = new SecurityLivePostureService.ApiAccessSnapshot();
            sparseApiAccess.username = 'api refresh_' + 'token user';
            sparseApiAccess.permissionSetNames = null;
            SecurityLivePostureService.testApiAccessSnapshots = new List<SecurityLivePostureService.ApiAccessSnapshot>{
                null,
                sparseApiAccess
            };

            SecurityLivePostureService.HighRiskPermissionSnapshot sparsePermission = new SecurityLivePostureService.HighRiskPermissionSnapshot();
            sparsePermission.userId = createSyntheticUserId(902);
            sparsePermission.permissionLabels = null;
            SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>{
                null,
                sparsePermission
            };

            Integer dmlBefore = Limits.getDmlStatements();
            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            Integer dmlAfter = Limits.getDmlStatements();

            System.assertEquals(dmlBefore, dmlAfter);
            System.assertEquals('Partial', response.status);

            SecurityLivePostureService.LivePostureCard activeSessions = findCard(
                response,
                'live.sessions.active_now'
            );
            System.assertEquals('1', activeSessions.displayValue);
            System.assertEquals(1, activeSessions.detailRows.size());
            System.assert(
                activeSessions.detailRows[0].title.contains('[redacted]')
            );
            System.assertEquals(
                'Current session',
                activeSessions.detailRows[0].detail
            );
            System.assertEquals(
                'Inactive user',
                activeSessions.detailRows[0].status
            );

            SecurityLivePostureService.LivePostureCard frozenUsers = findCard(
                response,
                'live.users.frozen_now'
            );
            SecurityLivePostureService.LivePostureCard lockedUsers = findCard(
                response,
                'live.users.locked_now'
            );
            System.assertEquals('1', frozenUsers.displayValue);
            System.assertEquals('1', lockedUsers.displayValue);
            System.assert(
                frozenUsers.detailRows[0].title.contains('[redacted]')
            );
            System.assert(
                lockedUsers.detailRows[0].title.contains('[redacted]')
            );

            SecurityLivePostureService.LivePostureCard failedLogins = findCard(
                response,
                'live.logins.failed_24h'
            );
            System.assertEquals('2', failedLogins.displayValue);
            Boolean sawLoginFallback = false;
            Boolean sawSanitisedLoginApplication = false;
            for (
                SecurityLivePostureService.LivePostureDetailRow row : failedLogins.detailRows
            ) {
                System.assertEquals('Failed login', row.title);
                sawLoginFallback =
                    sawLoginFallback || row.detail == 'Authentication attempt';
                sawSanitisedLoginApplication =
                    sawSanitisedLoginApplication ||
                    row.detail.contains('[redacted]');
                System.assert(row.detail.indexOf('session_id') < 0);
            }
            System.assertEquals(true, sawLoginFallback);
            System.assertEquals(true, sawSanitisedLoginApplication);

            SecurityLivePostureService.LivePostureCard certificateCard = findCard(
                response,
                'live.certificates.expiring_24h'
            );
            System.assertEquals(false, certificateCard.isAvailable);
            System.assertEquals('Unavailable', certificateCard.displayValue);

            SecurityLivePostureService.LivePostureCard apiCard = findCard(
                response,
                'live.api.api_enabled_users_now'
            );
            System.assertEquals('1', apiCard.displayValue);
            System.assertEquals('High', apiCard.severity);
            System.assert(apiCard.detailRows[0].title.contains('[redacted]'));
            System.assert(apiCard.detailRows[0].detail.contains('[redacted]'));

            System.assertEquals(
                true,
                hasCard(response, 'live.identity.delegated_admin_active_now')
            );
            System.assertEquals(
                false,
                hasCard(response, 'live.identity.login_access_granted_now')
            );

            String responseText = JSON.serialize(response).toLowerCase();
            System.assertEquals(-1, responseText.indexOf('access_token'));
            System.assertEquals(-1, responseText.indexOf('refresh_token'));
            System.assertEquals(-1, responseText.indexOf('client_secret'));
            System.assertEquals(-1, responseText.indexOf('session_id'));
            System.assertEquals(-1, responseText.indexOf('password'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void mediumOnlyAuditAndLicenceBoundariesRemainReviewable() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.AuditSnapshot mediumAudit = buildAuditSnapshot(
                System.now().addHours(-1),
                'Updated Experience configuration',
                'Changed refresh_' +
                    'token, client_' +
                    'secret and private_' +
                    'key references',
                'Communities'
            );
            mediumAudit.createdByUsername = 'auditor@example.test';
            SecurityLivePostureService.testAuditSnapshots = new List<SecurityLivePostureService.AuditSnapshot>{
                null,
                buildAuditSnapshot(
                    null,
                    'Updated Experience configuration',
                    'No timestamp',
                    'Communities'
                ),
                buildAuditSnapshot(
                    System.now().addDays(-2),
                    'Updated Experience configuration',
                    'Outside the live window',
                    'Communities'
                ),
                mediumAudit
            };
            SecurityLivePostureService.testLicenceSnapshots = new List<SecurityLivePostureService.LicenceCapacitySnapshot>{
                null,
                buildLicenceSnapshot(
                    'Salesforce User License',
                    'Ten Percent Remaining',
                    100,
                    90
                ),
                buildLicenceSnapshot(
                    'Permission Set License',
                    'Five Licences Remaining',
                    10,
                    5
                ),
                buildLicenceSnapshot(
                    'Package License',
                    'Above Both Thresholds',
                    100,
                    89
                ),
                buildLicenceSnapshot(
                    'Package License',
                    'Missing Total',
                    null,
                    1
                ),
                buildLicenceSnapshot(
                    'Package License',
                    'Missing Usage',
                    10,
                    null
                ),
                buildLicenceSnapshot(
                    'Package License',
                    'Invalid Negative Total',
                    -1,
                    0
                )
            };

            SecurityLivePostureService.LivePostureResponse response = SecurityLivePostureService.getLivePosture();
            SecurityLivePostureService.LivePostureCard auditCard = findCard(
                response,
                'live.setup.sensitive_changes_24h'
            );
            SecurityLivePostureService.LivePostureCard licenceCard = findCard(
                response,
                'live.licences.pressure_now'
            );

            System.assertEquals('Ready', response.status);
            System.assertEquals('1', auditCard.displayValue);
            System.assertEquals('Medium', auditCard.severity);
            System.assertEquals(1, auditCard.detailRows.size());
            System.assertEquals('Sensitive', auditCard.detailRows[0].status);
            System.assertEquals('Medium', auditCard.detailRows[0].risk);
            System.assertEquals(
                'auditor@example.test',
                auditCard.detailRows[0].source
            );
            System.assert(
                auditCard.detailRows[0].detail.contains('[redacted]')
            );

            System.assertEquals('2', licenceCard.displayValue);
            System.assertEquals('Medium', licenceCard.severity);
            System.assertEquals(2, licenceCard.detailRows.size());
            System.assert(
                licenceCard.warning.contains(
                    'Some licence sources were not safely available'
                )
            );

            Set<String> licenceTitles = new Set<String>();
            for (
                SecurityLivePostureService.LivePostureDetailRow row : licenceCard.detailRows
            ) {
                licenceTitles.add(row.title);
                System.assertEquals('Medium', row.risk);
            }
            System.assert(
                licenceTitles.contains('Ten Percent Remaining'),
                'Exactly ten percent remaining should be medium pressure.'
            );
            System.assert(
                licenceTitles.contains('Five Licences Remaining'),
                'Exactly five remaining licences should be medium pressure.'
            );

            String responseText = JSON.serialize(response).toLowerCase();
            System.assertEquals(-1, responseText.indexOf('refresh_token'));
            System.assertEquals(-1, responseText.indexOf('client_secret'));
            System.assertEquals(-1, responseText.indexOf('private_key'));
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    @IsTest
    static void dynamicSourceReadersCoerceSupportedTypesAndFailClosed() {
        try {
            SecurityLivePostureService.resetTestOverrides();
            User currentUser = [
                SELECT Id, IsActive, Username
                FROM User
                WHERE Id = :UserInfo.getUserId()
            ];
            User textRow = new User();
            textRow.put('Alias', 'true');
            User decimalRow = new User();
            decimalRow.put('LastName', '42.5');
            User invalidDecimalRow = new User();
            invalidDecimalRow.put('LastName', 'not-a-decimal');
            Contact dateRow = new Contact(Birthdate = Date.today());
            User textDateRow = new User();
            textDateRow.put(
                'LastName',
                String.valueOf(Date.today()) + ' ignored'
            );
            User blankDateRow = new User();
            blankDateRow.put('LastName', ' ');
            User invalidDateRow = new User();
            invalidDateRow.put('LastName', 'not-a-date');
            Datetime observedAt = System.now().addMinutes(-5);
            Event datetimeRow = new Event(StartDateTime = observedAt);

            System.assertEquals(
                currentUser.Id,
                SecurityLivePostureService.readId(currentUser, 'Id')
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readId(
                    currentUser,
                    'MissingField__c'
                ),
                'Unknown identifier fields must fail closed.'
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readBoolean(new User(), 'IsActive')
            );
            System.assertEquals(
                true,
                SecurityLivePostureService.readBoolean(currentUser, 'IsActive')
            );
            System.assertEquals(
                true,
                SecurityLivePostureService.readBoolean(textRow, 'Alias')
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readBoolean(
                    textRow,
                    'MissingField__c'
                ),
                'Unknown Boolean fields must fail closed.'
            );
            System.assertEquals(
                'true',
                SecurityLivePostureService.readString(textRow, 'Alias')
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readString(
                    textRow,
                    'MissingField__c'
                ),
                'Unknown text fields must fail closed.'
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readDecimal(new User(), 'LastName')
            );
            System.assertEquals(
                Decimal.valueOf('42.5'),
                SecurityLivePostureService.readDecimal(decimalRow, 'LastName')
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readDecimal(
                    invalidDecimalRow,
                    'LastName'
                ),
                'Invalid numeric text must fail closed.'
            );
            System.assertEquals(
                Date.today(),
                SecurityLivePostureService.readDate(dateRow, 'Birthdate')
            );
            System.assertEquals(
                Date.today(),
                SecurityLivePostureService.readDate(textDateRow, 'LastName')
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readDate(blankDateRow, 'LastName')
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readDate(invalidDateRow, 'LastName'),
                'Invalid date text must fail closed.'
            );
            System.assertEquals(
                observedAt,
                SecurityLivePostureService.readDatetime(
                    datetimeRow,
                    'StartDateTime'
                )
            );
            System.assertEquals(
                null,
                SecurityLivePostureService.readDatetime(
                    datetimeRow,
                    'MissingField__c'
                ),
                'Unknown Datetime fields must fail closed.'
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }
    @IsTest
    static void controllerReturnsLivePostureDto() {
        try {
            seedEmptyOverrides();
            SecurityLivePostureService.testSessionSnapshots = new List<SecurityLivePostureService.SessionSnapshot>{
                buildSessionSnapshot(
                    UserInfo.getUserId(),
                    true,
                    'Standard User',
                    true
                )
            };

            Test.startTest();
            SecurityLivePostureService.LivePostureResponse response = SecurityObservatoryController.getLiveSecurityPosture();
            Test.stopTest();

            System.assertNotEquals(null, response);
            System.assertEquals('Ready', response.status);
            System.assertEquals(
                '1',
                findCard(response, 'live.sessions.active_now').displayValue
            );
            System.assertEquals(true, response.supportsExport);
            System.assertEquals(
                true,
                findCard(response, 'live.sessions.active_now').supportsDetail
            );
        } finally {
            SecurityLivePostureService.resetTestOverrides();
        }
    }

    private class ObservatoryRowCounts {
        Integer scans;
        Integer findings;
        Integer details;
        Integer assets;
        Integer metrics;
    }

    private static User buildLivePostureUserRow(
        Id userId,
        Id profileId,
        String userType,
        String name,
        String username
    ) {
        return (User) JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'Id' => userId,
                    'ProfileId' => profileId,
                    'Name' => name,
                    'Username' => username,
                    'IsActive' => true,
                    'UserType' => userType
                }
            ),
            User.class
        );
    }

    private static void seedLivePostureProfileFixtures(
        List<User> activeUsers,
        Id readableProfileId
    ) {
        SecurityLivePostureService.testApiAccessSnapshots = null;
        SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
        SecurityLivePostureService.testActiveUserRows = activeUsers;
        SecurityLivePostureService.testActiveUserRemainingRowsOverride = activeUsers.size() + 1;
        SecurityLivePostureService.testApiProfileRemainingRowsOverride = activeUsers.size();
        SecurityLivePostureService.testApiProfileRows = new List<Profile>{
            new Profile(Id = readableProfileId, PermissionsApiEnabled = false)
        };
        SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>();
        SecurityLivePostureService.testHighRiskPermissionSetRows = new List<SObject>();
        Profile highRiskProfile = new Profile(Id = readableProfileId);
        for (String fieldName : getHighRiskProfileFixtureFields().values()) {
            highRiskProfile.put(fieldName, false);
        }
        SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>{ highRiskProfile };
        SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = activeUsers.size();
    }

    private static void seedEmptyOverrides() {
        SecurityLivePostureService.resetTestOverrides();
        SecurityLivePostureService.testSessionSnapshots = new List<SecurityLivePostureService.SessionSnapshot>();
        SecurityLivePostureService.testUserStatusSnapshots = new List<SecurityLivePostureService.UserStatusSnapshot>();
        SecurityLivePostureService.testLoginSnapshots = new List<SecurityLivePostureService.LoginSnapshot>();
        SecurityLivePostureService.testAuditSnapshots = new List<SecurityLivePostureService.AuditSnapshot>();
        SecurityLivePostureService.testCertificateDataOverride = buildCertificateData(
            new List<Date>(),
            false
        );
        SecurityLivePostureService.testLicenceSnapshots = new List<SecurityLivePostureService.LicenceCapacitySnapshot>();
        SecurityLivePostureService.testApiAccessSnapshots = new List<SecurityLivePostureService.ApiAccessSnapshot>();
        SecurityLivePostureService.testHighRiskPermissionSnapshots = new List<SecurityLivePostureService.HighRiskPermissionSnapshot>();
        SecurityLivePostureService.testDelegatedAdminMemberSnapshots = new List<SecurityLivePostureService.DelegatedAdminMemberSnapshot>();
        SecurityLivePostureService.testLockedUserSurfaceAvailableOverride = true;
    }

    private static AuthSession buildAuthSessionRow(Id userId, Boolean isCurrent) {
        return (AuthSession) JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'UsersId' => userId,
                    'IsCurrent' => isCurrent
                }
            ),
            AuthSession.class
        );
    }

    private static User buildSessionUserRow(
        Id userId,
        String name,
        String username,
        Boolean isActive,
        String profileName
    ) {
        return (User) JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'Id' => userId,
                    'Name' => name,
                    'Username' => username,
                    'IsActive' => isActive,
                    'Profile' => new Map<String, Object>{
                        'Name' => profileName
                    }
                }
            ),
            User.class
        );
    }

    private static void assertSessionSnapshotsRejected(String expectedMessage) {
        Boolean rejected = false;
        try {
            SecurityLivePostureService.getSessionSnapshots();
        } catch (Exception ex) {
            rejected = true;
            System.assert(ex.getMessage().contains(expectedMessage), ex.getMessage());
        }
        System.assertEquals(true, rejected);
    }

    private static void assertSessionUsersRejected(
        Set<Id> requested,
        String expectedMessage
    ) {
        Boolean rejected = false;
        try {
            SecurityLivePostureService.getSessionUsersById(requested);
        } catch (Exception ex) {
            rejected = true;
            System.assert(ex.getMessage().contains(expectedMessage), ex.getMessage());
        }
        System.assertEquals(true, rejected);
    }

    private static void assertSessionUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        for (String key : new List<String>{
            'live.sessions.active_now',
            'live.sessions.admin_now',
            'live.sessions.inactive_user_now'
        }) {
            SecurityLivePostureService.LivePostureCard card = findCard(response, key);
            System.assertEquals(false, card.isAvailable);
            System.assertEquals('Unavailable', card.status);
            System.assertEquals(null, card.countValue);
            System.assertEquals(false, card.isClickable);
            System.assertEquals(false, card.supportsDetail);
            System.assertEquals(0, card.detailRows.size());
            System.assertEquals('Live session posture is temporarily unavailable.', card.detailMessage);
        }
        System.assert(response.warnings.contains('Live session posture is temporarily unavailable.'));
    }

    private static String userStatusLockFieldName() {
        Map<String, Schema.SObjectField> fields = UserLogin.SObjectType.getDescribe().fields.getMap();
        if (fields.containsKey('IsPasswordLocked')) {
            return 'IsPasswordLocked';
        }
        return fields.containsKey('IsLocked') ? 'IsLocked' : null;
    }

    private static SObject buildUserLoginRow(
        Id userId,
        Boolean isFrozen,
        Boolean isLocked
    ) {
        Map<String, Object> values = new Map<String, Object>{
            'UserId' => userId,
            'IsFrozen' => isFrozen
        };
        String lockFieldName = userStatusLockFieldName();
        if (lockFieldName != null) {
            values.put(lockFieldName, isLocked);
        }
        return (UserLogin) JSON.deserialize(JSON.serialize(values), UserLogin.class);
    }

    private static LoginHistory buildLoginHistoryRow(
        Id userId,
        Datetime loginTime,
        String status
    ) {
        return (LoginHistory) JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'UserId' => userId,
                    'LoginTime' => loginTime,
                    'LoginType' => 'Application',
                    'Application' => 'Security Observatory',
                    'Status' => status
                }
            ),
            LoginHistory.class
        );
    }

    private static void assertUserStatusSnapshotsRejected(String expectedMessage) {
        Boolean rejected = false;
        try {
            SecurityLivePostureService.getUserStatusSnapshots();
        } catch (Exception ex) {
            rejected = true;
            System.assert(ex.getMessage().contains(expectedMessage), ex.getMessage());
        }
        System.assertEquals(true, rejected);
    }

    private static void assertUserStatusUsersRejected(
        Set<Id> requested,
        String expectedMessage
    ) {
        Boolean rejected = false;
        try {
            SecurityLivePostureService.getUserStatusUsersById(requested);
        } catch (Exception ex) {
            rejected = true;
            System.assert(ex.getMessage().contains(expectedMessage), ex.getMessage());
        }
        System.assertEquals(true, rejected);
    }

    private static void assertUserStatusUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        for (String key : new List<String>{ 'live.users.frozen_now', 'live.users.locked_now' }) {
            SecurityLivePostureService.LivePostureCard card = findCard(response, key);
            System.assertEquals(false, card.isAvailable);
            System.assertEquals('Unavailable', card.status);
            System.assertEquals(null, card.countValue);
            System.assertEquals(false, card.isClickable);
            System.assertEquals(false, card.supportsDetail);
            System.assertEquals(0, card.detailRows.size());
            System.assertEquals('Live user status posture is temporarily unavailable.', card.detailMessage);
        }
        System.assert(response.warnings.contains('Live user status posture is temporarily unavailable.'));
    }

    private static void assertLoginSnapshotsRejected(String expectedMessage) {
        Boolean rejected = false;
        try {
            SecurityLivePostureService.getLoginSnapshots();
        } catch (Exception ex) {
            rejected = true;
            System.assert(ex.getMessage().contains(expectedMessage), ex.getMessage());
        }
        System.assertEquals(true, rejected);
    }

    private static void assertLoginUsersRejected(
        Set<Id> requested,
        String expectedMessage
    ) {
        Boolean rejected = false;
        try {
            SecurityLivePostureService.getLoginUsersById(requested);
        } catch (Exception ex) {
            rejected = true;
            System.assert(ex.getMessage().contains(expectedMessage), ex.getMessage());
        }
        System.assertEquals(true, rejected);
    }

    private static void assertLoginUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        SecurityLivePostureService.LivePostureCard card = findCard(
            response,
            'live.logins.failed_24h'
        );
        System.assertEquals(false, card.isAvailable);
        System.assertEquals('Unavailable', card.status);
        System.assertEquals(null, card.countValue);
        System.assertEquals(false, card.isClickable);
        System.assertEquals(false, card.supportsDetail);
        System.assertEquals(0, card.detailRows.size());
        System.assertEquals('Live login posture is temporarily unavailable.', card.detailMessage);
        System.assert(response.warnings.contains('Live login posture is temporarily unavailable.'));
    }

    private static List<SObject> buildRepeatedAuditRows(
        Integer rowCount,
        SObject row
    ) {
        List<SObject> rows = new List<SObject>();
        for (Integer index = 0; index < rowCount; index++) {
            rows.add(row);
        }
        return rows;
    }

    private static SObject buildSetupAuditRow(
        Datetime createdDate,
        String action,
        String displayText,
        String section,
        Id createdById
    ) {
        Schema.SObjectType auditType = Schema.getGlobalDescribe().get('SetupAuditTrail');
        Map<String, Schema.SObjectField> fields = auditType.getDescribe().fields.getMap();
        Map<String, Object> values = new Map<String, Object>{ 'CreatedDate' => createdDate };
        if (fields.containsKey('Action')) {
            values.put('Action', action);
        }
        if (fields.containsKey('Display')) {
            values.put('Display', displayText);
        }
        if (fields.containsKey('Section')) {
            values.put('Section', section);
        }
        if (fields.containsKey('CreatedById') && createdById != null) {
            values.put('CreatedById', createdById);
        }
        return (SObject) JSON.deserialize(JSON.serialize(values), SetupAuditTrail.class);
    }

    private static void assertSetupAuditRejected(String expectedMessage) {
        Boolean rejected = false;
        try {
            SecurityLivePostureService.getAuditSnapshots();
        } catch (Exception ex) {
            rejected = true;
            System.assert(ex.getMessage().contains(expectedMessage), ex.getMessage());
        }
        System.assertEquals(true, rejected);
    }

    private static void assertCreatedByUsersRejected(
        Set<Id> requested,
        String expectedMessage
    ) {
        Boolean rejected = false;
        try {
            SecurityLivePostureService.getCreatedByUsersById(requested);
        } catch (Exception ex) {
            rejected = true;
            System.assert(ex.getMessage().contains(expectedMessage), ex.getMessage());
        }
        System.assertEquals(true, rejected);
    }

    private static void assertSetupAuditUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        SecurityLivePostureService.LivePostureCard card = findCard(
            response,
            'live.setup.sensitive_changes_24h'
        );
        System.assertEquals(false, card.isAvailable);
        System.assertEquals('Unavailable', card.status);
        System.assertEquals(null, card.countValue);
        System.assertEquals(false, card.isClickable);
        System.assertEquals(
            'Live Setup Audit Trail posture is temporarily unavailable.',
            card.detailMessage
        );
        System.assert(
            response.warnings.contains(
                'Live Setup Audit Trail posture is temporarily unavailable.'
            )
        );
    }

    private static List<String> licenceSources() {
        List<String> sources = new List<String>{ 'user', 'permissionSet' };
        if (Schema.getGlobalDescribe().containsKey('PackageLicense')) {
            sources.add('package');
        }
        return sources;
    }

    private static void setLicenceRemainingRows(String source, Integer rows) {
        if (source == 'user') {
            SecurityLivePostureService.testUserLicenceRemainingRowsOverride = rows;
        } else if (source == 'permissionSet') {
            SecurityLivePostureService.testPermissionSetLicenceRemainingRowsOverride = rows;
        } else {
            SecurityLivePostureService.testPackageLicenceRemainingRowsOverride = rows;
        }
    }

    private static void setLicenceRows(String source, List<SObject> rows) {
        if (source == 'user') {
            SecurityLivePostureService.testUserLicenceRows = rows;
        } else if (source == 'permissionSet') {
            SecurityLivePostureService.testPermissionSetLicenceRows = rows;
        } else {
            SecurityLivePostureService.testPackageLicenceRows = rows;
        }
    }

    private static List<SecurityLivePostureService.LicenceCapacitySnapshot> queryLicenceSource(
        String source
    ) {
        if (source == 'user') {
            return SecurityLivePostureService.querySalesforceUserLicences();
        }
        if (source == 'permissionSet') {
            return SecurityLivePostureService.queryPermissionSetLicences();
        }
        return SecurityLivePostureService.queryPackageLicences();
    }

    private static void assertLicenceSourceRejected(String source, String expectedMessage) {
        Boolean rejected = false;
        try {
            queryLicenceSource(source);
        } catch (Exception ex) {
            rejected = ex.getMessage().contains(expectedMessage);
        }
        System.assert(rejected, source + ' must reject incomplete evidence: ' + expectedMessage);
    }

    private static SObject buildLicenceRow(
        String objectName,
        String nameField,
        String nameValue
    ) {
        Schema.SObjectType objectType = Schema.getGlobalDescribe().get(objectName);
        Map<String, Schema.SObjectField> fields = objectType.getDescribe().fields.getMap();
        Map<String, Object> values = new Map<String, Object>();
        if (fields.containsKey(nameField)) {
            values.put(nameField, nameValue);
        }
        String totalField = objectName == 'PackageLicense'
            ? 'AllowedLicenses'
            : 'TotalLicenses';
        if (fields.containsKey(totalField)) {
            values.put(totalField, 10);
        }
        if (fields.containsKey('UsedLicenses')) {
            values.put('UsedLicenses', 9);
        }
        return (SObject) JSON.deserialize(JSON.serialize(values), Type.forName(objectName));
    }

    private static SecurityLivePostureService.LivePostureCard findCard(
        SecurityLivePostureService.LivePostureResponse response,
        String key
    ) {
        for (SecurityLivePostureService.LivePostureCard card : response.cards) {
            if (card.key == key) {
                return card;
            }
        }

        System.assert(false, 'Expected live posture card not found: ' + key);
        return null;
    }

    private static void seedHighRiskPermissionSetOverrides(
        List<SObject> permissionSetRows
    ) {
        seedEmptyOverrides();
        SecurityLivePostureService.testApiAccessSnapshots = null;
        SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>();
        SecurityLivePostureService.testHighRiskPermissionSnapshots = null;
        SecurityLivePostureService.testHighRiskPermissionSetRows = permissionSetRows;
        Map<String, String> profileFields = getHighRiskProfileFixtureFields();
        List<User> activeUsers = [
            SELECT Id, Name, Username, ProfileId, Profile.Name, UserType, LastLoginDate
            FROM User
            WHERE Id = :UserInfo.getUserId()
            WITH USER_MODE
        ];
        System.assertEquals(1, activeUsers.size());
        SecurityLivePostureService.testActiveUserRemainingRowsOverride = 2;
        SecurityLivePostureService.testActiveUserRows = activeUsers;
        Set<Id> profileIds = new Set<Id>{ activeUsers[0].ProfileId };
        Profile apiProfile = new Profile(Id = activeUsers[0].ProfileId);
        apiProfile.put('PermissionsApiEnabled', false);
        SecurityLivePostureService.testApiProfileRemainingRowsOverride = 1;
        SecurityLivePostureService.testApiProfileRows = new List<Profile>{ apiProfile };
        SecurityLivePostureService.testHighRiskProfileRows = new List<SObject>();
        for (Id profileId : profileIds) {
            Profile row = new Profile(Id = profileId);
            for (String fieldName : profileFields.values()) {
                row.put(fieldName, false);
            }
            SecurityLivePostureService.testHighRiskProfileRows.add(row);
        }
        System.assert(!profileIds.isEmpty());
        SecurityLivePostureService.testHighRiskProfileRemainingRowsOverride = profileIds.size();
    }

    private static void assertHighRiskPermissionSetUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        SecurityLivePostureService.LivePostureCard card = findCard(
            response,
            'live.identity.high_risk_permission_users_now'
        );
        System.assertEquals(false, card.isAvailable);
        System.assertEquals('Unavailable', card.displayValue);
        System.assertEquals('Unavailable', card.status);
        System.assertEquals(null, card.countValue);
        System.assertEquals(false, card.isClickable);
        System.assertEquals(false, card.supportsDetail);
        System.assertEquals(0, card.detailRows.size());
        System.assertEquals('Partial', response.status);
    }

    private static Map<String, String> getHighRiskProfileFixtureFields() {
        Map<String, Schema.SObjectField> availableFields = Profile.SObjectType.getDescribe()
            .fields.getMap();
        Map<String, String> fieldsByLabel = new Map<String, String>();
        for (
            String fieldName : new List<String>{
                'PermissionsManageUsers',
                'PermissionsResetPasswords',
                'PermissionsManageProfilesPermissionsets',
                'PermissionsViewAllUsers',
                'PermissionsModifyAllData',
                'PermissionsViewAllData',
                'PermissionsExportReport',
                'PermissionsWeeklyDataExport',
                'PermissionsDataExport',
                'PermissionsQueryAllFiles',
                'PermissionsManageLoginAccessPolicies'
            }
        ) {
            if (availableFields.containsKey(fieldName)) {
                fieldsByLabel.put(fieldName, fieldName);
            }
        }
        if (fieldsByLabel.containsKey('PermissionsWeeklyDataExport')) {
            fieldsByLabel.remove('PermissionsDataExport');
        }
        System.assert(!fieldsByLabel.isEmpty());
        return fieldsByLabel;
    }

    private static void assertHighRiskProfileUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        SecurityLivePostureService.LivePostureCard card = findCard(
            response,
            'live.identity.high_risk_permission_users_now'
        );
        System.assertEquals(false, card.isAvailable);
        System.assertEquals('Unavailable', card.displayValue);
        System.assertNotEquals('Ready', card.status);
        System.assertEquals(
            null,
            card.countValue,
            'Missing Profile evidence must never become zero.'
        );
        System.assertEquals(false, card.isClickable);
        System.assertEquals(
            0,
            card.detailRows.size(),
            'Partial Profile evidence must not expose details.'
        );
        System.assertEquals('Partial', response.status);
    }

    private static void assertApiProfileUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        SecurityLivePostureService.LivePostureCard card = findCard(
            response,
            'live.api.api_enabled_users_now'
        );
        System.assertEquals(false, card.isAvailable);
        System.assertEquals('Unavailable', card.displayValue);
        System.assertNotEquals('Ready', card.status);
        System.assertEquals(
            null,
            card.countValue,
            'Incomplete Profile evidence must never become zero.'
        );
        System.assertEquals(false, card.isClickable);
        System.assertEquals(
            0,
            card.detailRows.size(),
            'Incomplete Profile evidence must not expose partial details.'
        );
        System.assertEquals('Partial', response.status);
    }

    private static void assertCardsEquivalent(
        SecurityLivePostureService.LivePostureCard expected,
        SecurityLivePostureService.LivePostureCard actual,
        String message
    ) {
        System.assertEquals(expected.key, actual.key, message + ' Key');
        System.assertEquals(expected.label, actual.label, message + ' Label');
        System.assertEquals(
            expected.windowLabel,
            actual.windowLabel,
            message + ' Window'
        );
        System.assertEquals(
            expected.countValue,
            actual.countValue,
            message + ' Count'
        );
        System.assertEquals(
            expected.displayValue,
            actual.displayValue,
            message + ' Display'
        );
        System.assertEquals(
            expected.severity,
            actual.severity,
            message + ' Severity'
        );
        System.assertEquals(expected.status, actual.status, message + ' Status');
        System.assertEquals(
            expected.summary,
            actual.summary,
            message + ' Summary'
        );
        System.assertEquals(
            expected.warning,
            actual.warning,
            message + ' Warning'
        );
        System.assertEquals(
            expected.isAvailable,
            actual.isAvailable,
            message + ' Availability'
        );
        System.assertEquals(
            expected.isClickable,
            actual.isClickable,
            message + ' Clickability'
        );
        System.assertEquals(
            expected.supportsDetail,
            actual.supportsDetail,
            message + ' Detail support'
        );
        System.assertEquals(
            expected.detailLabel,
            actual.detailLabel,
            message + ' Detail label'
        );
        System.assertEquals(
            expected.detailMessage,
            actual.detailMessage,
            message + ' Detail message'
        );
        System.assertEquals(
            serialiseSortedDetailRows(expected.detailRows),
            serialiseSortedDetailRows(actual.detailRows),
            message + ' Detail rows'
        );
    }

    private static List<String> serialiseSortedDetailRows(
        List<SecurityLivePostureService.LivePostureDetailRow> rows
    ) {
        List<String> serialisedRows = new List<String>();
        for (SecurityLivePostureService.LivePostureDetailRow row : rows) {
            serialisedRows.add(JSON.serialize(row));
        }
        serialisedRows.sort();
        return serialisedRows;
    }

    private static Boolean hasCard(
        SecurityLivePostureService.LivePostureResponse response,
        String key
    ) {
        for (SecurityLivePostureService.LivePostureCard card : response.cards) {
            if (card.key == key) {
                return true;
            }
        }
        return false;
    }

    private static ObservatoryRowCounts countObservatoryRows() {
        ObservatoryRowCounts counts = new ObservatoryRowCounts();
        counts.scans = [SELECT COUNT() FROM Security_Scan__c];
        counts.findings = [SELECT COUNT() FROM Security_Finding__c];
        counts.details = [SELECT COUNT() FROM Security_Scan_Detail__c];
        counts.assets = [SELECT COUNT() FROM Security_Asset__c];
        counts.metrics = [SELECT COUNT() FROM Security_Metric__c];
        return counts;
    }

    private static void assertNoObservatoryRowsInserted(
        ObservatoryRowCounts beforeCounts,
        ObservatoryRowCounts afterCounts
    ) {
        System.assertEquals(
            beforeCounts.scans,
            afterCounts.scans,
            'Live posture must not insert scan rows.'
        );
        System.assertEquals(
            beforeCounts.findings,
            afterCounts.findings,
            'Live posture must not insert finding rows.'
        );
        System.assertEquals(
            beforeCounts.details,
            afterCounts.details,
            'Live posture must not insert detail rows.'
        );
        System.assertEquals(
            beforeCounts.assets,
            afterCounts.assets,
            'Live posture must not insert asset rows.'
        );
        System.assertEquals(
            beforeCounts.metrics,
            afterCounts.metrics,
            'Live posture must not insert metric rows.'
        );
    }

    private static SecurityLivePostureService.SessionSnapshot buildSessionSnapshot(
        Id userId,
        Boolean userActive,
        String profileName,
        Boolean isCurrent
    ) {
        SecurityLivePostureService.SessionSnapshot snapshot = new SecurityLivePostureService.SessionSnapshot();
        snapshot.userId = userId;
        snapshot.userActive = userActive;
        snapshot.profileName = profileName;
        snapshot.isCurrent = isCurrent;
        return snapshot;
    }

    private static SecurityLivePostureService.UserStatusSnapshot buildUserStatusSnapshot(
        Id userId,
        Boolean isFrozen,
        Boolean isLocked,
        Boolean lockFieldAvailable
    ) {
        SecurityLivePostureService.UserStatusSnapshot snapshot = new SecurityLivePostureService.UserStatusSnapshot();
        snapshot.userId = userId;
        snapshot.isFrozen = isFrozen;
        snapshot.isLocked = isLocked;
        snapshot.lockFieldAvailable = lockFieldAvailable;
        return snapshot;
    }

    private static SecurityLivePostureService.LoginSnapshot buildLoginSnapshot(
        Datetime loginTime,
        String status
    ) {
        SecurityLivePostureService.LoginSnapshot snapshot = new SecurityLivePostureService.LoginSnapshot();
        snapshot.loginTime = loginTime;
        snapshot.status = status;
        return snapshot;
    }

    private static SecurityLivePostureService.AuditSnapshot buildAuditSnapshot(
        Datetime createdDate,
        String action,
        String displayText,
        String section
    ) {
        SecurityLivePostureService.AuditSnapshot snapshot = new SecurityLivePostureService.AuditSnapshot();
        snapshot.createdDate = createdDate;
        snapshot.action = action;
        snapshot.displayText = displayText;
        snapshot.section = section;
        return snapshot;
    }

    private static CertificateScanner.CertificateData buildCertificateData(
        List<Date> expiryDates,
        Boolean hadError
    ) {
        CertificateScanner.CertificateData data = new CertificateScanner.CertificateData();
        data.hadError = hadError;
        data.certificates = new List<CertificateScanner.CertificateRecord>();

        for (Date expiryDate : expiryDates) {
            data.certificates.add(
                buildCertificateRecord(
                    'Certificate ' + String.valueOf(expiryDate),
                    expiryDate,
                    null
                )
            );
        }

        return data;
    }

    private static CertificateScanner.CertificateRecord buildCertificateRecord(
        String masterLabel,
        Date expirationDate,
        String certificateType
    ) {
        CertificateScanner.CertificateRecord record = new CertificateScanner.CertificateRecord();
        record.masterLabel = masterLabel;
        record.expirationDate = expirationDate;
        record.certificateType = certificateType;
        record.isActive = true;
        return record;
    }

    private static SecurityLivePostureService.LicenceCapacitySnapshot buildLicenceSnapshot(
        String sourceType,
        String licenceName,
        Decimal totalLicences,
        Decimal usedLicences
    ) {
        SecurityLivePostureService.LicenceCapacitySnapshot snapshot = new SecurityLivePostureService.LicenceCapacitySnapshot();
        snapshot.sourceType = sourceType;
        snapshot.licenceName = licenceName;
        snapshot.totalLicences = totalLicences;
        snapshot.usedLicences = usedLicences;
        return snapshot;
    }

    private static SecurityLivePostureService.ApiAccessSnapshot buildApiAccessSnapshot(
        Id userId,
        String username,
        String name,
        String profileName,
        String userType,
        Datetime lastLoginDate
    ) {
        SecurityLivePostureService.ApiAccessSnapshot snapshot = new SecurityLivePostureService.ApiAccessSnapshot();
        snapshot.userId = userId;
        snapshot.username = username;
        snapshot.name = name;
        snapshot.profileName = profileName;
        snapshot.userType = userType;
        snapshot.lastLoginDate = lastLoginDate;
        snapshot.profileApiEnabled = true;
        return snapshot;
    }

    private static void seedApiPermissionSetAssignmentOverrides(
        Integer remainingRows,
        List<PermissionSetAssignment> rows
    ) {
        seedEmptyOverrides();
        SecurityLivePostureService.testApiAccessSnapshots = null;
        SecurityLivePostureService.testApiPermissionSetRemainingRowsOverride = 2;
        SecurityLivePostureService.testApiPermissionSetRows = new List<PermissionSet>{
            buildApiPermissionSetRow()
        };
        SecurityLivePostureService.testApiPermissionSetAssignmentRemainingRowsOverride = remainingRows;
        SecurityLivePostureService.testApiPermissionSetAssignmentRows = rows;
    }

    private static void seedApiActiveUserFixture() {
        List<User> activeUsers = [
            SELECT Id, Name, Username, ProfileId, Profile.Name, UserType, LastLoginDate
            FROM User
            WHERE Id = :UserInfo.getUserId() AND IsActive = TRUE
            WITH USER_MODE
        ];
        System.assertEquals(1, activeUsers.size());
        SecurityLivePostureService.testActiveUserRemainingRowsOverride = 2;
        SecurityLivePostureService.testActiveUserRows = activeUsers;
        Profile apiProfile = new Profile(Id = activeUsers[0].ProfileId);
        apiProfile.put('PermissionsApiEnabled', false);
        SecurityLivePostureService.testApiProfileRemainingRowsOverride = 1;
        SecurityLivePostureService.testApiProfileRows = new List<Profile>{ apiProfile };
    }

    private static PermissionSetAssignment buildApiPermissionSetAssignmentRow(
        Id userId
    ) {
        return new PermissionSetAssignment(
            AssigneeId = userId,
            PermissionSetId = buildApiPermissionSetRow().Id
        );
    }

    private static PermissionSet buildApiPermissionSetRow() {
        return new PermissionSet(
            Id = createSyntheticId('0PS'),
            Name = 'Synthetic_Api_Access',
            Label = 'Synthetic API Access'
        );
    }

    private static SecurityLivePostureService.HighRiskPermissionSnapshot buildHighRiskPermissionSnapshot(
        Id userId,
        Set<String> permissionLabels
    ) {
        SecurityLivePostureService.HighRiskPermissionSnapshot snapshot = new SecurityLivePostureService.HighRiskPermissionSnapshot();
        snapshot.userId = userId;
        snapshot.permissionLabels = permissionLabels;
        return snapshot;
    }

    private static Id createSyntheticId(String prefix) {
        String safePrefix = String.isBlank(prefix) ? '005' : prefix.left(3);
        return Id.valueOf(safePrefix + '000000000000');
    }

    private static Id createSyntheticUserId(Integer seed) {
        String suffix = String.valueOf(seed == null ? 1 : seed)
            .leftPad(12, '0');
        return Id.valueOf('005' + suffix);
    }

    private static void seedDelegatedAdminTailOverrides(Id userId) {
        seedEmptyOverrides();
        SecurityLivePostureService.testDelegatedAdminMemberSnapshots = null;
        SecurityLivePostureService.testDelegatedAdminUserRemainingRowsOverride = 1;
        SecurityLivePostureService.testDelegatedAdminUserRows = new List<User>{
            buildDelegatedAdminUserRow(userId)
        };
        SecurityLivePostureService.testDelegatedAdminUserLoginRemainingRowsOverride = 2;
        SecurityLivePostureService.testDelegatedAdminUserLoginRows = new List<UserLogin>{
            buildDelegatedAdminLoginRow(userId, false)
        };
        Test.setMock(
            HttpCalloutMock.class,
            new DelegatedAdminLivePostureMock(userId)
        );
    }

    private static User buildDelegatedAdminUserRow(Id userId) {
        return (User) JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'Id' => userId,
                    'Name' => 'Delegated Administrator',
                    'Username' => 'delegated.admin@example.test',
                    'IsActive' => true
                }
            ),
            User.class
        );
    }

    private static UserLogin buildDelegatedAdminLoginRow(
        Id userId,
        Boolean isFrozen
    ) {
        return (UserLogin) JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'UserId' => userId,
                    'IsFrozen' => isFrozen
                }
            ),
            UserLogin.class
        );
    }

    private static void assertDelegatedAdminLoginRejected(
        Id userId,
        String expectedMessage
    ) {
        String failure;
        try {
            SecurityLivePostureService.getFrozenStatusByUserId(
                new Set<Id>{ userId }
            );
        } catch (Exception ex) {
            failure = ex.getMessage();
        }
        System.assertEquals(expectedMessage, failure);
    }

    private static void assertDelegatedAdminTailUnavailable(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        SecurityLivePostureService.LivePostureCard card = findCard(
            response,
            'live.identity.delegated_admin_active_now'
        );
        System.assertEquals(false, card.isAvailable);
        System.assertEquals('Unavailable', card.displayValue);
        System.assertEquals('Unavailable', card.status);
        System.assertEquals(null, card.countValue);
        System.assertEquals(false, card.isClickable);
        System.assertEquals(false, card.supportsDetail);
        System.assertEquals(0, card.detailRows.size());
        System.assertEquals('Ready', response.status);
        assertOnlyCertificateAdvisory(response);
        System.assertEquals(
            true,
            findCard(response, 'live.api.api_enabled_users_now').isAvailable
        );
        System.assertEquals(
            true,
            findCard(response, 'live.identity.high_risk_permission_users_now')
                .isAvailable
        );
    }

    private static void assertOnlyCertificateAdvisory(
        SecurityLivePostureService.LivePostureResponse response
    ) {
        System.assertEquals(
            new List<String>{
                'Certificate expiry is day-based in the current Tooling API surface and is rounded to today/tomorrow.'
            },
            response.warnings,
            'Only the certificate date-precision advisory is expected; delegated admin adds no summary warning.'
        );
    }

    private class DelegatedAdminLivePostureMock implements HttpCalloutMock {
        private Id userId;
        private Integer statusCode;

        private DelegatedAdminLivePostureMock(Id userId) {
            this.userId = userId;
            this.statusCode = 200;
        }

        private DelegatedAdminLivePostureMock(Id userId, Integer statusCode) {
            this(userId);
            this.statusCode = statusCode;
        }

        public HttpResponse respond(HttpRequest request) {
            System.assert(
                request.getEndpoint().contains(
                    '/services/data/v67.0/tooling/query/?q='
                )
            );
            String decodedEndpoint = EncodingUtil.urlDecode(
                request.getEndpoint(),
                'UTF-8'
            );
            System.assert(
                decodedEndpoint.contains(
                    'FROM DelegateGroupMember LIMIT 50000'
                )
            );
            HttpResponse response = new HttpResponse();
            response.setStatusCode(statusCode);
            if (statusCode != 200) {
                response.setBody('[{"errorCode":"INSUFFICIENT_ACCESS"}]');
                return response;
            }
            List<Object> records = new List<Object>();
            if (userId != null) {
                records.add(new Map<String, Object>{ 'UserOrGroupId' => userId });
                records.add(
                    new Map<String, Object>{
                        'UserOrGroupId' => createSyntheticId('00G')
                    }
                );
            }
            response.setBody(
                JSON.serialize(
                    new Map<String, Object>{
                        'totalSize' => records.size(),
                        'done' => true,
                        'records' => records
                    }
                )
            );
            return response;
        }
    }
}
