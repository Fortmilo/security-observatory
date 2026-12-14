@IsTest
private class SecurityObservatoryDetailReadServiceTest {
    @IsTest
    static void genericMetricAndFindingPagesPreserveRowsAndPagination() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-READ-GENERIC');
            Security_Scan_Detail__c firstDetail = buildScanDetail(
                scan.Id,
                'finding.requested',
                'metric.requested',
                'Permission Set Assignment',
                'detail-first'
            );
            firstDetail.SubjectName__c = ('Needle User ' +
            SecurityIpTestInputs.IPV6);
            firstDetail.SourceRecordName__c = ('High Risk Permission Set ' +
            SecurityIpTestInputs.IPV4);
            firstDetail.Application__c = 'Permission Set Group';
            firstDetail.Evidence__c = ('Observed ' +
            SecurityIpTestInputs.IPV4 +
            ' and ' +
            SecurityIpTestInputs.IPV6 +
            '.');

            Security_Scan_Detail__c secondDetail = buildScanDetail(
                scan.Id,
                'finding.requested',
                'metric.requested',
                'Permission Set Group Assignment',
                'detail-second'
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{ firstDetail, secondDetail },
                AccessLevel.SYSTEM_MODE
            );
            firstDetail.Evidence_Type__c = null;
            Database.update(firstDetail, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse firstPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'metric.requested',
                null,
                null,
                1
            );
            SecurityObservatoryController.PagedScanDetailResponse secondPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'metric.requested',
                null,
                firstPage.nextCursor,
                1
            );
            SecurityObservatoryController.PagedScanDetailResponse searchPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'metric.requested',
                'Needle',
                'not-an-id',
                100
            );
            SecurityObservatoryController.PagedScanDetailResponse findingPage = SecurityObservatoryDetailReadService.getFindingDetailsPage(
                scan.Id,
                'finding.requested',
                'Permission Set Group Assignment',
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(1, firstPage.rows.size());
            System.assertEquals(true, firstPage.hasMore);
            System.assertNotEquals(null, firstPage.nextCursor);
            System.assertEquals(1, secondPage.rows.size());
            System.assertEquals(false, secondPage.hasMore);
            System.assertNotEquals(
                firstPage.rows[0].detailId,
                secondPage.rows[0].detailId
            );
            System.assertEquals(50, searchPage.pageSize);
            System.assertEquals(1, searchPage.rows.size());
            System.assertEquals(
                'Needle User [redacted]',
                searchPage.rows[0].subjectName
            );
            String serialisedSearchPage = JSON.serialize(searchPage);
            System.assertEquals(
                false,
                serialisedSearchPage.contains(SecurityIpTestInputs.IPV4)
            );
            System.assertEquals(
                false,
                serialisedSearchPage.contains(SecurityIpTestInputs.IPV6)
            );
            System.assertEquals(
                'High Risk Permission Set [redacted]',
                searchPage.rows[0].sourceRecordName
            );
            System.assertEquals(
                'Permission Set Group',
                searchPage.rows[0].application
            );
            System.assertEquals(null, searchPage.rows[0].evidenceType);
            System.assertEquals(1, findingPage.rows.size());
            System.assertEquals(
                'finding.requested',
                findingPage.rows[0].findingKey
            );
        }
    }

    @IsTest
    static void connectedAppFallbackPagesWithRealCursor() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan(
                'SEC-DETAIL-CONNECTED-APP-CURSOR'
            );
            System.assertEquals(
                UserInfo.getOrganizationId(),
                scan.SourceOrgId__c
            );

            List<Security_Asset_Source__c> sourceRows = new List<Security_Asset_Source__c>();
            for (Integer i = 0; i < 3; i++) {
                String sourceRecordId = '0SO_CURSOR_' + String.valueOf(i);
                Security_Asset__c assetRecord = createAsset(
                    'Cursor Connected App ' + String.valueOf(i),
                    'ConnectedApplication:' + sourceRecordId
                );
                Security_Asset_Source__c sourceRecord = new Security_Asset_Source__c();
                sourceRecord.SecurityAsset__c = assetRecord.Id;
                sourceRecord.AssetSourceKey__c =
                    UserInfo.getOrganizationId() +
                    '|ConnectedApplication|' +
                    sourceRecordId;
                sourceRecord.SourceOrgId__c = UserInfo.getOrganizationId();
                sourceRecord.SourceOrgName__c = 'Test Org';
                sourceRecord.SourceOrgType__c = 'Sandbox';
                sourceRecord.SourceType__c = 'Connected App';
                sourceRecord.SourceObjectApiName__c = 'ConnectedApplication';
                sourceRecord.SourceRecordId__c = sourceRecordId;
                sourceRecord.SourceRecordName__c =
                    'Cursor Connected App ' + String.valueOf(i);
                sourceRecord.SourceStatus__c = 'Active';
                sourceRecord.FirstSeenAt__c = System.now();
                sourceRecord.LastSeenAt__c = System.now();
                sourceRecord.LastChangedAt__c = System.now();
                sourceRecord.SnapshotHash__c = 'detail-read-source-' +
                    String.valueOf(i);
                sourceRecord.Evidence__c =
                    'Sanitised connected app evidence.';
                sourceRecord.RetainUntil__c = Date.today().addDays(365);
                sourceRows.add(sourceRecord);
            }
            Database.insert(sourceRows, AccessLevel.SYSTEM_MODE);

            Set<Id> expectedSourceIds = new Set<Id>();
            for (Security_Asset_Source__c sourceRecord : sourceRows) {
                expectedSourceIds.add(sourceRecord.Id);
            }
            List<Security_Asset_Source__c> orderedSources = [
                SELECT Id
                FROM Security_Asset_Source__c
                WHERE Id IN :expectedSourceIds
                WITH USER_MODE
                ORDER BY Id ASC
            ];
            System.assertEquals(3, orderedSources.size());
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'connected_apps.total_count'
                    WITH USER_MODE
                ]
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse firstPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'connected_apps.total_count',
                null,
                null,
                2
            );
            SecurityObservatoryController.PagedScanDetailResponse secondPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'connected_apps.total_count',
                null,
                firstPage.nextCursor,
                2
            );
            Test.stopTest();

            System.assertEquals(2, firstPage.rows.size());
            System.assertEquals(2, firstPage.returnedCount);
            System.assertEquals(2, firstPage.pageSize);
            System.assertEquals(true, firstPage.hasMore);
            System.assertEquals(false, String.isBlank(firstPage.nextCursor));
            System.assertEquals(orderedSources[0].Id, firstPage.rows[0].detailId);
            System.assertEquals(orderedSources[1].Id, firstPage.rows[1].detailId);
            System.assertEquals(
                String.valueOf(firstPage.rows[1].detailId),
                firstPage.nextCursor
            );

            System.assertEquals(1, secondPage.rows.size());
            System.assertEquals(1, secondPage.returnedCount);
            System.assertEquals(2, secondPage.pageSize);
            System.assertEquals(false, secondPage.hasMore);
            System.assertEquals(orderedSources[2].Id, secondPage.rows[0].detailId);
            System.assertEquals(
                String.valueOf(secondPage.rows[0].detailId),
                secondPage.nextCursor
            );

            Set<Id> returnedSourceIds = new Set<Id>();
            for (
                SecurityObservatoryController.ScanDetailRow row : firstPage.rows
            ) {
                returnedSourceIds.add(row.detailId);
            }
            for (
                SecurityObservatoryController.ScanDetailRow row : secondPage.rows
            ) {
                returnedSourceIds.add(row.detailId);
            }
            System.assertEquals(3, returnedSourceIds.size());
            System.assertEquals(expectedSourceIds, returnedSourceIds);
        }
    }

    @IsTest
    static void detailReadsPreserveInactiveUserAndFallbackRules() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-READ-FALLBACK');
            Security_Scan_Detail__c inactiveUserDetail = buildScanDetail(
                scan.Id,
                null,
                'users.inactive_count',
                'Inactive User',
                'inactive-user'
            );
            inactiveUserDetail.UserActive__c = false;

            Security_Scan_Detail__c inactiveOAuthDetail = buildScanDetail(
                scan.Id,
                null,
                'oauth.active_token_count',
                'Active OAuth Token',
                'inactive-oauth'
            );
            inactiveOAuthDetail.Section__c = 'OAuth';
            inactiveOAuthDetail.UserActive__c = false;
            inactiveOAuthDetail.SourceObjectApiName__c = 'OAuthToken';

            Security_Scan_Detail__c inactiveAuthorizationDetail = buildScanDetail(
                scan.Id,
                null,
                'oauth.inactive_user_app_authorization_count',
                'Inactive User OAuth Authorisation',
                'inactive-oauth-authorization'
            );
            inactiveAuthorizationDetail.Section__c = 'OAuth';
            inactiveAuthorizationDetail.UserActive__c = false;
            inactiveAuthorizationDetail.SourceObjectApiName__c = 'OAuthToken';
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    inactiveUserDetail,
                    inactiveOAuthDetail,
                    inactiveAuthorizationDetail
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Asset__c assetRecord = createAsset();
            createAssetSource(assetRecord.Id, 'Needle Connected App');
            createAssetUsage(
                scan.Id,
                assetRecord.Id,
                'active@example.test',
                true,
                'Active',
                'Active App',
                'Sanitised OAuth usage summary.'
            );
            createAssetUsage(
                scan.Id,
                assetRecord.Id,
                null,
                false,
                'Stale',
                null,
                null
            );
            insertMetric(
                scan.Id,
                'oauth.apps_with_tokens_count',
                'Applications With Retained OAuth Authorisations',
                1
            );
            insertMetric(
                scan.Id,
                'oauth.inactive_user_app_authorization_count',
                'OAuth App Authorisations For Inactive Users',
                1
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse inactiveUserPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'users.inactive_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse storedOAuthPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.active_token_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse connectedAppPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'connected_apps.total_count',
                'Needle',
                'not-an-id',
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse stalePage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.stale_token_count',
                'Stale',
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse inactiveUserOAuthPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.inactive_user_authorized_user_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse inactiveAuthorizationPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.inactive_user_app_authorization_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse appsWithTokensPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.apps_with_tokens_count',
                null,
                null,
                1
            );
            Test.stopTest();

            System.assertEquals(0, inactiveUserPage.rows.size());
            System.assertEquals(
                'not_retained',
                inactiveUserPage.availabilityState
            );
            System.assertEquals(
                'Aggregate count only; no safe detail rows were retained for this scan.',
                inactiveUserPage.unavailableReason
            );
            System.assertEquals(2, storedOAuthPage.rows.size());
            System.assertEquals('available', storedOAuthPage.availabilityState);
            System.assertEquals(null, storedOAuthPage.unavailableReason);
            for (
                SecurityObservatoryController.ScanDetailRow row : storedOAuthPage.rows
            ) {
                System.assertEquals('OAuth usage summary', row.detailType);
                System.assertEquals('OAuth usage summary', row.apiType);
                System.assertEquals(
                    'Aggregated OAuth usage from earlier scan data',
                    row.platform
                );
            }
            System.assertEquals(1, connectedAppPage.rows.size());
            System.assertEquals(
                'Connected App',
                connectedAppPage.rows[0].detailType
            );
            System.assertEquals(
                'Needle Connected App',
                connectedAppPage.rows[0].subjectName
            );
            System.assertEquals(1, stalePage.rows.size());
            System.assertEquals(
                'OAuth usage summary',
                stalePage.rows[0].detailType
            );
            System.assertEquals(
                'Unknown username',
                stalePage.rows[0].subjectName
            );
            System.assertEquals(
                'Unknown OAuth App',
                stalePage.rows[0].application
            );
            System.assert(
                stalePage.rows[0]
                    .evidence.contains(
                        'Token values and token identifiers are not stored.'
                    )
            );
            System.assertEquals(1, inactiveUserOAuthPage.rows.size());
            System.assertEquals(
                'Inactive or Frozen User OAuth Usage Summary',
                inactiveUserOAuthPage.rows[0].detailType
            );
            System.assertEquals(1, inactiveAuthorizationPage.rows.size());
            System.assertEquals(
                'OAuth usage summary',
                inactiveAuthorizationPage.rows[0].detailType
            );
            System.assertEquals(1, appsWithTokensPage.rows.size());
            System.assertEquals(false, appsWithTokensPage.hasMore);
            System.assertEquals(
                'Application With Retained OAuth Authorisations',
                appsWithTokensPage.rows[0].detailType
            );
            System.assertEquals(
                'Test Connected App',
                appsWithTokensPage.rows[0].application
            );
            System.assertEquals(
                null,
                appsWithTokensPage.rows[0].subjectUsername
            );
        }
    }

    @IsTest
    static void oauthAuthorisationWordingRequiresConfirmedRowGrain() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-OAUTH-GRAIN-MIXED');
            Security_Scan_Detail__c legacyDetail = buildScanDetail(
                scan.Id,
                null,
                'oauth.inactive_user_app_authorization_count',
                'Inactive User OAuth Authorisation',
                'legacy-inactive-oauth'
            );
            legacyDetail.Section__c = 'OAuth';
            legacyDetail.SourceObjectApiName__c = 'OAuthToken';
            legacyDetail.UserActive__c = false;

            Security_Scan_Detail__c observedDetail = buildScanDetail(
                scan.Id,
                null,
                'oauth.inactive_user_app_authorization_count',
                'Inactive User OAuth Authorisation',
                'observed-inactive-oauth'
            );
            observedDetail.Section__c = 'OAuth';
            observedDetail.SourceObjectApiName__c = 'OAuthToken';
            observedDetail.UserActive__c = false;
            observedDetail.Evidence__c = 'Inactive user OAuth authorisation. App=Example; User=reviewer@example.test; UserFrozen=false; TokenCreated=2026-09-24. Token values and token identifiers are not stored.';
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    legacyDetail,
                    observedDetail
                },
                AccessLevel.SYSTEM_MODE
            );
            insertMetric(
                scan.Id,
                'oauth.inactive_user_app_authorization_count',
                'OAuth App Authorisations For Inactive Users',
                2
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.inactive_user_app_authorization_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(2, page.rows.size());
            Map<String, String> detailTypeByKey = new Map<String, String>();
            for (SecurityObservatoryController.ScanDetailRow row : page.rows) {
                detailTypeByKey.put(row.detailKey, row.detailType);
            }
            System.assertEquals(
                'OAuth usage summary',
                detailTypeByKey.get('legacy-inactive-oauth')
            );
            System.assertEquals(
                'Inactive User OAuth Authorisation',
                detailTypeByKey.get('observed-inactive-oauth')
            );
        }
    }

    @IsTest
    static void mixedOAuthUsageFallbackKeepsEachRowAtItsRetainedGrain() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-OAUTH-USAGE-MIXED');
            Security_Asset__c assetRecord = createAsset();
            createAssetUsage(
                scan.Id,
                assetRecord.Id,
                'legacy@example.test',
                true,
                'Active',
                'Test Connected App',
                'Sanitised OAuth usage summary.'
            );
            createAssetUsage(
                scan.Id,
                assetRecord.Id,
                'observed@example.test',
                true,
                'Active',
                'Test Connected App',
                'OAuth authorisation observed. Token values are not stored.'
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.active_token_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals('available', page.availabilityState);
            System.assertEquals(null, page.availabilityReasonCode);
            System.assertEquals(2, page.rows.size());
            Map<String, String> detailTypeByUser = new Map<String, String>();
            for (SecurityObservatoryController.ScanDetailRow row : page.rows) {
                detailTypeByUser.put(row.subjectUsername, row.detailType);
            }
            System.assertEquals(
                'OAuth usage summary',
                detailTypeByUser.get('legacy@example.test')
            );
            System.assertEquals(
                'Observed OAuth Authorisation',
                detailTypeByUser.get('observed@example.test')
            );
        }
    }

    @IsTest
    static void frozenActiveOAuthUsageIsIncludedInHistoricalMetricFallback() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );
        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-FROZEN-OAUTH');
            Security_Asset__c assetRecord = createAsset();
            createAssetUsage(
                scan.Id,
                assetRecord.Id,
                'normal@example.test',
                true,
                'Active',
                'Review App',
                'Sanitised OAuth usage.'
            );
            createAssetUsage(
                scan.Id,
                assetRecord.Id,
                'frozen@example.test',
                true,
                'Active',
                'Review App',
                'Sanitised frozen OAuth usage.'
            );
            Security_Asset_Usage__c frozenUsage = [
                SELECT Id, UserFrozen__c
                FROM Security_Asset_Usage__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND Username__c = 'frozen@example.test'
                WITH USER_MODE
                LIMIT 1
            ];
            frozenUsage.UserFrozen__c = true;
            Database.update(frozenUsage, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.inactive_user_authorized_user_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(1, page.rows.size());
            System.assertEquals(
                'frozen@example.test',
                page.rows[0].subjectUsername
            );
            System.assertEquals(true, page.rows[0].userActive);
            System.assertEquals('Frozen user', page.rows[0].status);
            System.assertEquals(
                'Inactive or Frozen User OAuth Usage Summary',
                page.rows[0].detailType
            );
            System.assertEquals(
                false,
                JSON.serialize(page).contains(SecurityIpTestInputs.IPV4)
            );
        }
    }

    @IsTest
    static void identityAndInactiveSessionDetailsRequireVisibleReconcilingRows() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-IDENTITY-SESSION');
            insertMetric(
                scan.Id,
                'identity.mfa_sensitive_permission_count',
                'Sensitive identity permission grants',
                1
            );
            insertMetric(
                scan.Id,
                'sessions.inactive_user_current_session_count',
                'Inactive users with current sessions',
                1
            );
            insertMetric(
                scan.Id,
                'delegated_admin.risk_count',
                'Delegated admin review items',
                2
            );
            insertMetric(
                scan.Id,
                'login_access.grant_count',
                'Login access grants',
                1
            );

            Security_Scan_Detail__c identityDetail = buildScanDetail(
                scan.Id,
                null,
                'identity.mfa_sensitive_permission_count',
                'Sensitive Identity Permission',
                'identity-sensitive-permission'
            );
            identityDetail.Section__c = 'Identity';
            identityDetail.SourceObjectApiName__c = 'PermissionSet';

            Security_Scan_Detail__c inactiveIdentityDetail = buildScanDetail(
                scan.Id,
                null,
                'identity.mfa_sensitive_permission_count',
                'Sensitive Identity Permission',
                'inactive-identity-sensitive-permission'
            );
            inactiveIdentityDetail.Section__c = 'Identity';
            inactiveIdentityDetail.UserActive__c = false;
            inactiveIdentityDetail.SourceObjectApiName__c = 'PermissionSet';

            Security_Scan_Detail__c inactiveSessionDetail = buildScanDetail(
                scan.Id,
                null,
                'sessions.inactive_user_current_session_count',
                'Inactive User Current Session',
                'inactive-current-session'
            );
            inactiveSessionDetail.Section__c = 'Sessions';
            inactiveSessionDetail.UserActive__c = false;
            inactiveSessionDetail.SourceObjectApiName__c = 'AuthSession';
            inactiveSessionDetail.SourceRecordId__c = null;
            inactiveSessionDetail.Evidence__c = 'Inactive user has a current session. Session identifiers and raw IP addresses are not stored.';

            Security_Scan_Detail__c unrelatedInactiveDetail = buildScanDetail(
                scan.Id,
                null,
                'sessions.inactive_user_current_session_count',
                'Unrelated Inactive Detail',
                'unrelated-inactive-detail'
            );
            unrelatedInactiveDetail.Section__c = 'Sessions';
            unrelatedInactiveDetail.UserActive__c = false;
            unrelatedInactiveDetail.SourceObjectApiName__c = 'User';

            Security_Scan_Detail__c delegatedRiskDetail = buildScanDetail(
                scan.Id,
                null,
                'delegated_admin.risk_count',
                'Delegated Admin Inactive Member',
                'delegated-admin-inactive-member'
            );
            delegatedRiskDetail.Section__c = 'Identity';
            delegatedRiskDetail.UserActive__c = false;
            delegatedRiskDetail.SourceObjectApiName__c = 'User';

            Security_Scan_Detail__c delegatedGroupRiskDetail = buildScanDetail(
                scan.Id,
                null,
                'delegated_admin.risk_count',
                'Delegated Admin Risk',
                'delegated-admin-group-risk'
            );
            delegatedGroupRiskDetail.Section__c = 'Identity';
            delegatedGroupRiskDetail.UserActive__c = false;
            delegatedGroupRiskDetail.SourceObjectApiName__c = 'DelegatedGroup';

            Security_Scan_Detail__c delegatedActiveRiskDetail = buildScanDetail(
                scan.Id,
                null,
                'delegated_admin.risk_count',
                'Delegated Admin Risk',
                'delegated-admin-active-risk'
            );
            delegatedActiveRiskDetail.Section__c = 'Identity';
            delegatedActiveRiskDetail.UserActive__c = true;
            delegatedActiveRiskDetail.SourceObjectApiName__c = 'User';

            Security_Scan_Detail__c unrelatedDelegatedRiskDetail = buildScanDetail(
                scan.Id,
                null,
                'delegated_admin.risk_count',
                'Unrelated Delegated Admin Detail',
                'unrelated-delegated-admin-detail'
            );
            unrelatedDelegatedRiskDetail.Section__c = 'Identity';
            unrelatedDelegatedRiskDetail.UserActive__c = false;
            unrelatedDelegatedRiskDetail.SourceObjectApiName__c = 'PermissionSet';

            Security_Scan_Detail__c loginAccessDetail = buildScanDetail(
                scan.Id,
                null,
                'login_access.grant_count',
                'Login Access Grant',
                'login-access-inactive-grant'
            );
            loginAccessDetail.Section__c = 'Identity';
            loginAccessDetail.UserActive__c = false;
            loginAccessDetail.SourceObjectApiName__c = 'UserLogin';

            Security_Scan_Detail__c unrelatedLoginAccessDetail = buildScanDetail(
                scan.Id,
                null,
                'login_access.grant_count',
                'Unrelated Login Access Detail',
                'unrelated-login-access-detail'
            );
            unrelatedLoginAccessDetail.Section__c = 'Identity';
            unrelatedLoginAccessDetail.UserActive__c = false;
            unrelatedLoginAccessDetail.SourceObjectApiName__c = 'User';

            Database.insert(
                new List<Security_Scan_Detail__c>{
                    identityDetail,
                    inactiveIdentityDetail,
                    inactiveSessionDetail,
                    unrelatedInactiveDetail,
                    delegatedRiskDetail,
                    delegatedGroupRiskDetail,
                    delegatedActiveRiskDetail,
                    unrelatedDelegatedRiskDetail,
                    loginAccessDetail,
                    unrelatedLoginAccessDetail
                },
                AccessLevel.SYSTEM_MODE
            );

            Security_Scan_Detail__c persistedDelegatedGroupRiskDetail = [
                SELECT UserActive__c
                FROM Security_Scan_Detail__c
                WHERE Id = :delegatedGroupRiskDetail.Id
            ];
            System.assertEquals(
                false,
                persistedDelegatedGroupRiskDetail.UserActive__c,
                'A persisted delegated-group Checkbox value must be false, not a synthetic null state.'
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse identityPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'identity.mfa_sensitive_permission_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse sessionPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'sessions.inactive_user_current_session_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse delegatedRiskPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'delegated_admin.risk_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse loginAccessPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'login_access.grant_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(1, identityPage.rows.size());
            System.assertEquals('available', identityPage.availabilityState);
            System.assertEquals(
                'Sensitive Identity Permission',
                identityPage.rows[0].detailType
            );
            System.assertEquals(1, sessionPage.rows.size());
            System.assertEquals('available', sessionPage.availabilityState);
            System.assertEquals(false, sessionPage.rows[0].userActive);
            System.assertEquals(
                'AuthSession',
                sessionPage.rows[0].sourceObjectApiName
            );
            System.assertEquals(null, sessionPage.rows[0].sourceRecordId);
            System.assert(
                sessionPage.rows[0]
                    .evidence.contains(
                        'Session identifiers and raw IP addresses are not stored.'
                    )
            );
            System.assertEquals(2, delegatedRiskPage.rows.size());
            System.assertEquals(
                'available',
                delegatedRiskPage.availabilityState
            );
            Set<String> delegatedRiskDetailTypes = new Set<String>();
            Set<Boolean> delegatedRiskUserActiveStates = new Set<Boolean>();
            Set<String> delegatedRiskSourceObjectApiNames = new Set<String>();
            for (
                SecurityObservatoryController.ScanDetailRow row : delegatedRiskPage.rows
            ) {
                delegatedRiskDetailTypes.add(row.detailType);
                delegatedRiskUserActiveStates.add(row.userActive);
                delegatedRiskSourceObjectApiNames.add(row.sourceObjectApiName);
            }
            System.assertEquals(
                new Set<String>{
                    'Delegated Admin Inactive Member',
                    'Delegated Admin Risk'
                },
                delegatedRiskDetailTypes
            );
            System.assertEquals(
                new Set<Boolean>{ false },
                delegatedRiskUserActiveStates
            );
            System.assertEquals(
                new Set<String>{ 'DelegatedGroup', 'User' },
                delegatedRiskSourceObjectApiNames
            );
            System.assertEquals(1, loginAccessPage.rows.size());
            System.assertEquals('available', loginAccessPage.availabilityState);
            System.assertEquals(
                'Login Access Grant',
                loginAccessPage.rows[0].detailType
            );
            System.assertEquals(false, loginAccessPage.rows[0].userActive);
        }
    }

    @IsTest
    static void req077VisibilityUsesPersistableCheckboxClassifications() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan(
                'SEC-DETAIL-REQ077-CLASSIFICATIONS'
            );
            insertMetric(
                scan.Id,
                'identity.policy_checked_count',
                'Identity policy sources checked',
                1
            );
            insertMetric(
                scan.Id,
                'identity.users_with_broad_login_risk_count',
                'Users with broad login risk',
                1
            );
            insertMetric(
                scan.Id,
                'identity.policy_drift_count',
                'Identity policy drift users',
                1
            );
            insertMetric(
                scan.Id,
                'delegated_admin.group_count',
                'Delegated admin groups',
                2
            );
            insertMetric(
                scan.Id,
                'delegated_admin.active_member_count',
                'Active delegated admin members',
                1
            );
            insertMetric(
                scan.Id,
                'delegated_admin.grant_count',
                'Delegated admin grants',
                1
            );
            insertMetric(
                scan.Id,
                'delegated_admin.risk_count',
                'Delegated admin risk items',
                1
            );
            insertMetric(
                scan.Id,
                'login_access.checked_count',
                'Login access sources checked',
                1
            );
            insertMetric(
                scan.Id,
                'login_access.grant_count',
                'Login access grants',
                1
            );
            insertMetric(
                scan.Id,
                'login_access.active_user_grant_count',
                'Active users with login access grants',
                1
            );
            insertMetric(
                scan.Id,
                'login_access.review_required_count',
                'Login access grants requiring review',
                1
            );
            insertMetric(
                scan.Id,
                'logins.users_with_failed_login_count',
                'Users with failed logins',
                2
            );

            Security_Scan_Detail__c policyCheck = buildVisibilityDetail(
                scan.Id,
                'identity.policy_checked_count',
                'Identity Policy Check',
                'valid-identity-policy-check',
                false,
                'AuthConfig'
            );
            Security_Scan_Detail__c unrelatedPolicyCheck = buildVisibilityDetail(
                scan.Id,
                'identity.policy_checked_count',
                'Identity Policy Check',
                'invalid-identity-policy-check',
                false,
                'User'
            );
            Security_Scan_Detail__c broadLoginRisk = buildVisibilityDetail(
                scan.Id,
                'identity.users_with_broad_login_risk_count',
                'Broad Login Risk User',
                'valid-broad-login-risk',
                true,
                'User'
            );
            Security_Scan_Detail__c inactiveBroadLoginRisk = buildVisibilityDetail(
                scan.Id,
                'identity.users_with_broad_login_risk_count',
                'Broad Login Risk User',
                'invalid-inactive-broad-login-risk',
                false,
                'User'
            );
            Security_Scan_Detail__c policyDrift = buildVisibilityDetail(
                scan.Id,
                'identity.policy_drift_count',
                'Identity Policy Drift User',
                'valid-identity-policy-drift',
                true,
                'User'
            );
            Security_Scan_Detail__c inactivePolicyDrift = buildVisibilityDetail(
                scan.Id,
                'identity.policy_drift_count',
                'Identity Policy Drift User',
                'invalid-inactive-identity-policy-drift',
                false,
                'User'
            );
            Security_Scan_Detail__c delegatedGroup = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.group_count',
                'Delegated Admin Group',
                'historical-delegated-admin-group',
                false,
                'DelegatedGroup'
            );
            Security_Scan_Detail__c currentDelegatedGroup = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.group_count',
                'Delegated Admin Group',
                'valid-delegated-admin-group',
                false,
                'DelegateGroup'
            );
            Security_Scan_Detail__c unrelatedDelegatedGroup = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.group_count',
                'Delegated Admin Group',
                'invalid-delegated-admin-group',
                false,
                'User'
            );
            Security_Scan_Detail__c activeDelegatedMember = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.active_member_count',
                'Delegated Admin Member',
                'valid-active-delegated-member',
                true,
                'User'
            );
            Security_Scan_Detail__c inactiveDelegatedMember = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.active_member_count',
                'Delegated Admin Member',
                'invalid-inactive-delegated-member',
                false,
                'User'
            );
            Security_Scan_Detail__c delegatedGrant = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.grant_count',
                'Delegated Admin Grant',
                'valid-delegated-admin-grant',
                false,
                'User Access'
            );
            Security_Scan_Detail__c userShapedDelegatedGrant = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.grant_count',
                'Delegated Admin Grant',
                'invalid-user-shaped-delegated-grant',
                true,
                'User Access'
            );
            Security_Scan_Detail__c frozenDelegatedRiskMember = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.risk_count',
                'Delegated Admin Inactive Member',
                'valid-frozen-delegated-risk-member',
                true,
                'User'
            );
            Security_Scan_Detail__c unrelatedFrozenDelegatedRiskMember = buildVisibilityDetail(
                scan.Id,
                'delegated_admin.risk_count',
                'Delegated Admin Inactive Member',
                'invalid-frozen-delegated-risk-member',
                true,
                'PermissionSet'
            );
            Security_Scan_Detail__c loginAccessCheck = buildVisibilityDetail(
                scan.Id,
                'login_access.checked_count',
                'Login Access Source Check',
                'valid-login-access-check',
                false,
                'UserLogin'
            );
            Security_Scan_Detail__c unrelatedLoginAccessCheck = buildVisibilityDetail(
                scan.Id,
                'login_access.checked_count',
                'Login Access Source Check',
                'invalid-login-access-check',
                false,
                'User'
            );
            Security_Scan_Detail__c activeLoginAccessGrant = buildVisibilityDetail(
                scan.Id,
                'login_access.grant_count',
                'Login Access Grant',
                'valid-active-login-access-grant',
                true,
                'UserLogin'
            );
            Security_Scan_Detail__c unrelatedActiveLoginAccessGrant = buildVisibilityDetail(
                scan.Id,
                'login_access.grant_count',
                'Login Access Grant',
                'invalid-active-login-access-grant',
                true,
                'User'
            );
            Security_Scan_Detail__c activeUserLoginAccess = buildVisibilityDetail(
                scan.Id,
                'login_access.active_user_grant_count',
                'Active User Login Access',
                'valid-active-user-login-access',
                true,
                'UserLogin'
            );
            Security_Scan_Detail__c inactiveUserLoginAccess = buildVisibilityDetail(
                scan.Id,
                'login_access.active_user_grant_count',
                'Active User Login Access',
                'invalid-inactive-user-login-access',
                false,
                'UserLogin'
            );
            Security_Scan_Detail__c loginAccessReview = buildVisibilityDetail(
                scan.Id,
                'login_access.review_required_count',
                'Login Access Review Required',
                'valid-login-access-review',
                true,
                'UserLogin'
            );
            Security_Scan_Detail__c inactiveLoginAccessReview = buildVisibilityDetail(
                scan.Id,
                'login_access.review_required_count',
                'Login Access Review Required',
                'invalid-inactive-login-access-review',
                false,
                'UserLogin'
            );
            Security_Scan_Detail__c failedLoginUser = buildVisibilityDetail(
                scan.Id,
                'logins.users_with_failed_login_count',
                'Failed Login User',
                'valid-failed-login-user',
                false,
                'LoginHistory'
            );
            Security_Scan_Detail__c activeFailedLoginUser = buildVisibilityDetail(
                scan.Id,
                'logins.users_with_failed_login_count',
                'Failed Login User',
                'valid-active-failed-login-user',
                true,
                'LoginHistory'
            );
            failedLoginUser.SourceRecordId__c = null;
            activeFailedLoginUser.SourceRecordId__c = null;
            Security_Scan_Detail__c unrelatedFailedLoginUser = buildVisibilityDetail(
                scan.Id,
                'logins.users_with_failed_login_count',
                'Failed Login User',
                'invalid-failed-login-user',
                false,
                'User'
            );

            Database.insert(
                new List<Security_Scan_Detail__c>{
                    policyCheck,
                    unrelatedPolicyCheck,
                    broadLoginRisk,
                    inactiveBroadLoginRisk,
                    policyDrift,
                    inactivePolicyDrift,
                    delegatedGroup,
                    currentDelegatedGroup,
                    unrelatedDelegatedGroup,
                    activeDelegatedMember,
                    inactiveDelegatedMember,
                    delegatedGrant,
                    userShapedDelegatedGrant,
                    frozenDelegatedRiskMember,
                    unrelatedFrozenDelegatedRiskMember,
                    loginAccessCheck,
                    unrelatedLoginAccessCheck,
                    activeLoginAccessGrant,
                    unrelatedActiveLoginAccessGrant,
                    activeUserLoginAccess,
                    inactiveUserLoginAccess,
                    loginAccessReview,
                    inactiveLoginAccessReview,
                    failedLoginUser,
                    activeFailedLoginUser,
                    unrelatedFailedLoginUser
                },
                AccessLevel.SYSTEM_MODE
            );

            Set<Id> nonUserDetailIds = new Set<Id>{
                policyCheck.Id,
                delegatedGroup.Id,
                delegatedGrant.Id,
                loginAccessCheck.Id
            };
            for (Security_Scan_Detail__c persistedDetail : [
                SELECT UserActive__c
                FROM Security_Scan_Detail__c
                WHERE Id IN :nonUserDetailIds
            ]) {
                System.assertEquals(
                    false,
                    persistedDetail.UserActive__c,
                    'Non-user Checkbox rows must persist false rather than rely on a null state.'
                );
            }

            Test.startTest();
            assertMetricDetailKeys(
                scan.Id,
                'identity.policy_checked_count',
                new Set<String>{ 'valid-identity-policy-check' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'identity.users_with_broad_login_risk_count',
                new Set<String>{ 'valid-broad-login-risk' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'identity.policy_drift_count',
                new Set<String>{ 'valid-identity-policy-drift' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'delegated_admin.group_count',
                new Set<String>{
                    'historical-delegated-admin-group',
                    'valid-delegated-admin-group'
                }
            );
            assertMetricDetailKeys(
                scan.Id,
                'delegated_admin.active_member_count',
                new Set<String>{ 'valid-active-delegated-member' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'delegated_admin.grant_count',
                new Set<String>{ 'valid-delegated-admin-grant' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'delegated_admin.risk_count',
                new Set<String>{ 'valid-frozen-delegated-risk-member' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'login_access.checked_count',
                new Set<String>{ 'valid-login-access-check' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'login_access.grant_count',
                new Set<String>{ 'valid-active-login-access-grant' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'login_access.active_user_grant_count',
                new Set<String>{ 'valid-active-user-login-access' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'login_access.review_required_count',
                new Set<String>{ 'valid-login-access-review' }
            );
            assertMetricDetailKeys(
                scan.Id,
                'logins.users_with_failed_login_count',
                new Set<String>{
                    'valid-active-failed-login-user',
                    'valid-failed-login-user'
                }
            );
            Test.stopTest();
        }
    }

    @IsTest
    static void reconcilingMetricDetailFailsClosedOnRetainedCountMismatch() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-IDENTITY-MISMATCH');
            insertMetric(
                scan.Id,
                'delegated_admin.group_count',
                'Delegated admin groups',
                2
            );
            Security_Scan_Detail__c retainedDetail = buildScanDetail(
                scan.Id,
                null,
                'delegated_admin.group_count',
                'Delegated Admin Group',
                'delegated-admin-group'
            );
            retainedDetail.Section__c = 'Identity';
            retainedDetail.UserActive__c = false;
            retainedDetail.SourceObjectApiName__c = 'DelegatedGroup';
            Database.insert(retainedDetail, AccessLevel.SYSTEM_MODE);

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'delegated_admin.group_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(0, page.rows.size());
            System.assertEquals('unavailable', page.availabilityState);
            System.assertEquals(
                'Unavailable - retained detail does not match the aggregate count.',
                page.unavailableReason
            );
        }
    }

    @IsTest
    static void inactiveOAuthUserFallbackFailsClosedOnlyForInitialEmptyPage() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c noDetailScan = createScan(
                'SEC-DETAIL-OAUTH-INACTIVE-NOT-RETAINED'
            );
            insertMetric(
                noDetailScan.Id,
                'oauth.inactive_user_authorized_user_count',
                'Inactive Users With OAuth Authorisations',
                1
            );

            Security_Scan__c retainedFallbackScan = createScan(
                'SEC-DETAIL-OAUTH-INACTIVE-FALLBACK'
            );
            insertMetric(
                retainedFallbackScan.Id,
                'oauth.inactive_user_authorized_user_count',
                'Inactive Users With OAuth Authorisations',
                1
            );
            Security_Asset__c assetRecord = createAsset(
                'Inactive User OAuth Application',
                'ConnectedApplication:inactive-user-fallback'
            );
            createAssetUsage(
                retainedFallbackScan.Id,
                assetRecord.Id,
                'inactive@example.test',
                false,
                'Active',
                'Inactive User OAuth Application',
                'Sanitised inactive-user OAuth usage summary.'
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse initialEmptyPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                noDetailScan.Id,
                'oauth.inactive_user_authorized_user_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse retainedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                retainedFallbackScan.Id,
                'oauth.inactive_user_authorized_user_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse emptySearchPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                retainedFallbackScan.Id,
                'oauth.inactive_user_authorized_user_count',
                'No matching OAuth usage',
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse exhaustedCursorPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                retainedFallbackScan.Id,
                'oauth.inactive_user_authorized_user_count',
                null,
                retainedPage.nextCursor,
                25
            );
            Test.stopTest();

            System.assertEquals(0, initialEmptyPage.rows.size());
            System.assertEquals(
                'not_retained',
                initialEmptyPage.availabilityState
            );
            System.assertEquals(
                'Inactive or frozen-user OAuth usage summary detail was not retained for this scan.',
                initialEmptyPage.unavailableReason
            );
            System.assertEquals(1, retainedPage.rows.size());
            System.assertEquals('available', retainedPage.availabilityState);
            System.assertNotEquals(null, retainedPage.nextCursor);
            System.assertEquals(0, emptySearchPage.rows.size());
            System.assertEquals('available', emptySearchPage.availabilityState);
            System.assertEquals(null, emptySearchPage.unavailableReason);
            System.assertEquals(0, exhaustedCursorPage.rows.size());
            System.assertEquals(
                'available',
                exhaustedCursorPage.availabilityState
            );
            System.assertEquals(null, exhaustedCursorPage.unavailableReason);
        }
    }

    @IsTest
    static void topIssuesRetainedAuthorisationsReadAtIndividualGrain() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );
        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan(
                'SEC-DETAIL-TOP-OAUTH',
                'TopIssues'
            );
            Security_Asset__c assetRecord = createAsset();
            for (Integer index = 0; index < 5; index++) {
                createAssetUsage(
                    scan.Id,
                    assetRecord.Id,
                    'observed' + index + '@example.test',
                    true,
                    'Used in last 90 days',
                    'Test Connected App',
                    'OAuth authorisation observed. Token values are not stored.'
                );
            }
            insertMetric(
                scan.Id,
                'oauth.active_token_count',
                'OAuth authorisations',
                5
            );
            SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.active_token_count',
                null,
                null,
                25
            );
            System.assertEquals('TopIssues', scan.EffectiveEvidenceLevel__c);
            System.assertEquals('available', page.availabilityState);
            System.assertEquals(5, page.rows.size());
            for (SecurityObservatoryController.ScanDetailRow row : page.rows) {
                System.assertEquals(
                    'Observed OAuth Authorisation',
                    row.detailType
                );
            }
        }
    }

    @IsTest
    static void activeOAuthMetricWithoutRetainedRowsUsesCurrentEmptyState() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );
        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan(
                'SEC-DETAIL-OAUTH-EMPTY',
                'TopIssues'
            );
            insertMetric(
                scan.Id,
                'oauth.active_token_count',
                'Active OAuth Authorisations',
                1
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.active_token_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(0, page.rows.size());
            System.assertEquals('not_retained', page.availabilityState);
            System.assertEquals(
                'No retained OAuth authorisation rows were available for this scan.',
                page.unavailableReason
            );
        }
    }

    @IsTest
    static void oauthApplicationDetailUsesStableDistinctApplicationGrainAndFailsClosed() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-OAUTH-APPS');
            Security_Asset__c firstAsset = createAsset(
                'First OAuth Application',
                'ConnectedApplication:first-application'
            );
            Security_Asset__c secondAsset = createAsset(
                'Second OAuth Application',
                'ConnectedApplication:second-application'
            );
            Security_Asset__c thirdAsset = createAsset(
                'Third OAuth Application',
                'ConnectedApplication:third-application'
            );

            for (Integer i = 0; i < 4; i++) {
                createAssetUsage(
                    scan.Id,
                    firstAsset.Id,
                    'first-user-' + i + '@example.test',
                    true,
                    'Active',
                    'First display name',
                    'Sanitised OAuth usage summary.'
                );
            }
            for (Integer i = 0; i < 2; i++) {
                createAssetUsage(
                    scan.Id,
                    secondAsset.Id,
                    'second-user-' + i + '@example.test',
                    true,
                    'Active',
                    'Second display name',
                    'Sanitised OAuth usage summary.'
                );
            }
            createAssetUsage(
                scan.Id,
                thirdAsset.Id,
                'third-user@example.test',
                true,
                'Active',
                'Third display name',
                'Sanitised OAuth usage summary.'
            );
            insertMetric(
                scan.Id,
                'oauth.active_token_count',
                'Retained OAuth Grant Records Requiring Review',
                7
            );
            insertMetric(
                scan.Id,
                'oauth.apps_with_tokens_count',
                'Applications With Retained OAuth Authorisations',
                3
            );

            Security_Scan__c noDetailScan = createScan(
                'SEC-DETAIL-OAUTH-NOT-RETAINED'
            );
            insertMetric(
                noDetailScan.Id,
                'oauth.apps_with_tokens_count',
                'Applications With Retained OAuth Authorisations',
                2
            );
            Security_Scan__c notAssessedScan = createScan(
                'SEC-DETAIL-OAUTH-NOT-ASSESSED'
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse grantPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.active_token_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse firstApplicationPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.apps_with_tokens_count',
                null,
                null,
                2
            );
            SecurityObservatoryController.PagedScanDetailResponse secondApplicationPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.apps_with_tokens_count',
                null,
                firstApplicationPage.nextCursor,
                2
            );
            SecurityObservatoryController.PagedScanDetailResponse searchPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.apps_with_tokens_count',
                'Second OAuth',
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse notRetainedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                noDetailScan.Id,
                'oauth.apps_with_tokens_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse notAssessedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                notAssessedScan.Id,
                'oauth.apps_with_tokens_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(7, grantPage.rows.size());
            System.assertEquals('available', grantPage.availabilityState);
            for (
                SecurityObservatoryController.ScanDetailRow row : grantPage.rows
            ) {
                System.assertEquals('OAuth usage summary', row.detailType);
            }
            System.assertEquals(2, firstApplicationPage.rows.size());
            System.assertEquals(true, firstApplicationPage.hasMore);
            System.assertNotEquals(null, firstApplicationPage.nextCursor);
            System.assertEquals(1, secondApplicationPage.rows.size());
            System.assertEquals(false, secondApplicationPage.hasMore);

            Set<Id> returnedApplicationIds = new Set<Id>();
            Set<String> returnedApplicationNames = new Set<String>();
            for (
                SecurityObservatoryController.ScanDetailRow row : firstApplicationPage.rows
            ) {
                returnedApplicationIds.add(row.detailId);
                returnedApplicationNames.add(row.application);
                System.assertEquals(null, row.subjectUsername);
            }
            for (
                SecurityObservatoryController.ScanDetailRow row : secondApplicationPage.rows
            ) {
                returnedApplicationIds.add(row.detailId);
                returnedApplicationNames.add(row.application);
                System.assertEquals(null, row.subjectUsername);
            }
            System.assertEquals(3, returnedApplicationIds.size());
            System.assertEquals(
                new Set<Id>{ firstAsset.Id, secondAsset.Id, thirdAsset.Id },
                returnedApplicationIds
            );
            System.assertEquals(
                new Set<String>{
                    'First OAuth Application',
                    'Second OAuth Application',
                    'Third OAuth Application'
                },
                returnedApplicationNames
            );
            System.assertEquals(1, searchPage.rows.size());
            System.assertEquals(secondAsset.Id, searchPage.rows[0].detailId);
            System.assertEquals(
                'not_retained',
                notRetainedPage.availabilityState
            );
            System.assertEquals(
                'Application-level detail not retained at this evidence level.',
                notRetainedPage.unavailableReason
            );
            System.assertEquals(
                'not_assessed',
                notAssessedPage.availabilityState
            );
            System.assertEquals(
                'Not assessed — source returned no value for this metric.',
                notAssessedPage.unavailableReason
            );

            Security_Metric__c appsMetric = [
                SELECT Id, NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'oauth.apps_with_tokens_count'
                WITH USER_MODE
                LIMIT 1
            ];
            appsMetric.NumberValue__c = 4;
            Database.update(appsMetric, AccessLevel.SYSTEM_MODE);

            SecurityObservatoryController.PagedScanDetailResponse mismatchPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'oauth.apps_with_tokens_count',
                null,
                null,
                25
            );
            System.assertEquals(0, mismatchPage.rows.size());
            System.assertEquals('unavailable', mismatchPage.availabilityState);
            System.assertEquals(
                'Unavailable — retained application detail does not match the aggregate count.',
                mismatchPage.unavailableReason
            );
        }
    }

    @IsTest
    static void failedLoginDetailContractSeparatesAttemptsAndUsers() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan('SEC-DETAIL-READ-LOGINS');
            insertMetric(
                scan.Id,
                'logins.failed_count',
                'Failed login attempts',
                3
            );
            insertMetric(
                scan.Id,
                'logins.users_with_failed_login_count',
                'Users with failed logins',
                1
            );

            Security_Scan_Detail__c inactiveFailedLoginDetail = buildScanDetail(
                scan.Id,
                null,
                'logins.users_with_failed_login_count',
                'Failed Login User',
                'failed-login-inactive-user'
            );
            inactiveFailedLoginDetail.Section__c = 'Logins';
            inactiveFailedLoginDetail.UserActive__c = false;
            inactiveFailedLoginDetail.SourceObjectApiName__c = 'LoginHistory';
            inactiveFailedLoginDetail.SourceRecordId__c = null;
            inactiveFailedLoginDetail.Status__c = 'Failed';
            Database.insert(inactiveFailedLoginDetail, AccessLevel.SYSTEM_MODE);

            Security_Scan__c retainedAggregateOnlyScan = createScan(
                'SEC-DETAIL-READ-LOGINS-AGGREGATE'
            );
            insertMetric(
                retainedAggregateOnlyScan.Id,
                'logins.users_with_failed_login_count',
                'Users with failed logins',
                2
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse attemptsPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'logins.failed_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse userPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'logins.users_with_failed_login_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse aggregateOnlyUserPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                retainedAggregateOnlyScan.Id,
                'logins.users_with_failed_login_count',
                null,
                null,
                25
            );
            Test.stopTest();

            System.assertEquals(0, attemptsPage.rows.size());
            System.assertEquals('not_retained', attemptsPage.availabilityState);
            System.assertEquals(
                'Aggregate count only; no safe detail rows were retained for this scan.',
                attemptsPage.unavailableReason
            );
            System.assertEquals(1, userPage.rows.size());
            System.assertEquals('available', userPage.availabilityState);
            System.assertEquals(false, userPage.rows[0].userActive);
            System.assertEquals(
                'Failed Login User',
                userPage.rows[0].detailType
            );
            System.assertEquals(
                'logins.users_with_failed_login_count',
                userPage.rows[0].metricKey
            );
            System.assertEquals(0, aggregateOnlyUserPage.rows.size());
            System.assertEquals(
                'not_retained',
                aggregateOnlyUserPage.availabilityState
            );
            System.assertEquals(
                'Per-user detail not retained at this evidence level.',
                aggregateOnlyUserPage.unavailableReason
            );
        }
    }

    @IsTest
    static void loginRoutesUseCanonicalEventsAndUserSummaries() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            'l2routes'
        );
        System.runAs(viewer) {
            Security_Scan__c scan = createScan(
                'LOGIN-DETAIL-ROUTES',
                'Everything'
            );
            Map<String, Integer> expected = new Map<String, Integer>{
                'logins.total_attempt_count' => 3,
                'logins.success_count' => 1,
                'logins.failed_count' => 2,
                'logins.unique_user_count' => 2,
                'logins.users_with_failed_login_count' => 1,
                'logins.api_attempt_count' => 2,
                'logins.sso_attempt_count' => 1,
                'logins.unknown_country_count' => 1,
                'logins.legacy_tls_count' => 2
            };
            Map<String, Set<String>> expectedKeys = new Map<String, Set<String>>{
                'logins.total_attempt_count' => new Set<String>{
                    'login-success',
                    'login-failed-unknown',
                    'login-failed-api'
                },
                'logins.success_count' => new Set<String>{ 'login-success' },
                'logins.failed_count' => new Set<String>{
                    'login-failed-unknown',
                    'login-failed-api'
                },
                'logins.unique_user_count' => new Set<String>{
                    'login-user-failed',
                    'login-user-success'
                },
                'logins.users_with_failed_login_count' => new Set<String>{
                    'login-user-failed'
                },
                'logins.api_attempt_count' => new Set<String>{
                    'login-success',
                    'login-failed-api'
                },
                'logins.sso_attempt_count' => new Set<String>{
                    'login-success'
                },
                'logins.unknown_country_count' => new Set<String>{
                    'login-failed-unknown'
                },
                'logins.legacy_tls_count' => new Set<String>{
                    'login-success',
                    'login-failed-api'
                }
            };
            for (String key : expected.keySet()) {
                insertMetric(scan.Id, key, key, expected.get(key));
            }

            Security_Scan_Detail__c success = buildLoginEvidence(
                scan.Id,
                'Login Event',
                'login-success',
                'Success'
            );
            success.ApiType__c = 'API';
            success.LoginType__c = 'SSO';
            success.CountryIso__c = 'GBR';
            success.RiskLevel__c = 'High';
            success.SubjectName__c =
                'Success Reviewer ' + SecurityIpTestInputs.IPV4;
            Security_Scan_Detail__c failedUnknown = buildLoginEvidence(
                scan.Id,
                'Login Event',
                'login-failed-unknown',
                'Failed'
            );
            failedUnknown.ApiType__c = 'UI';
            failedUnknown.LoginType__c = 'Password';
            failedUnknown.CountryIso__c = 'Unknown';
            failedUnknown.RiskLevel__c = 'Low';
            failedUnknown.SubjectName__c = 'Failed Reviewer';
            Security_Scan_Detail__c failedApi = buildLoginEvidence(
                scan.Id,
                'Login Event',
                'login-failed-api',
                'Failed'
            );
            failedApi.ApiType__c = 'API';
            failedApi.LoginType__c = 'Password';
            failedApi.CountryIso__c = 'GBR';
            failedApi.RiskLevel__c = 'High';
            failedApi.SubjectName__c = 'Second Reviewer';
            Security_Scan_Detail__c failedUser = buildLoginEvidence(
                scan.Id,
                'Login User Summary',
                'login-user-failed',
                'Failed'
            );
            failedUser.SubjectName__c = 'Failed User Summary';
            failedUser.UserActive__c = false;
            Security_Scan_Detail__c successUser = buildLoginEvidence(
                scan.Id,
                'Login User Summary',
                'login-user-success',
                'Success'
            );
            successUser.SubjectName__c = 'Success User Summary';

            Security_Scan_Detail__c wrongSource = buildLoginEvidence(
                scan.Id,
                'Login Event',
                'login-wrong-source',
                'Failed'
            );
            wrongSource.SourceObjectApiName__c = 'AuthSession';
            Security_Scan_Detail__c unsanitised = buildLoginEvidence(
                scan.Id,
                'Login Event',
                'login-unsanitised',
                'Failed'
            );
            unsanitised.SensitiveDataRedacted__c = false;
            Security_Scan_Detail__c sourceId = buildLoginEvidence(
                scan.Id,
                'Login Event',
                'login-source-id',
                'Failed'
            );
            sourceId.SourceRecordId__c = 'legacy-source-id';
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    success,
                    failedUnknown,
                    failedApi,
                    failedUser,
                    successUser,
                    wrongSource,
                    unsanitised,
                    sourceId
                },
                AccessLevel.SYSTEM_MODE
            );

            Test.startTest();
            for (String key : expected.keySet()) {
                SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    scan.Id,
                    key,
                    null,
                    null,
                    25
                );
                assertReq077Availability(
                    page,
                    'available',
                    'exact_retained_detail'
                );
                System.assertEquals(expected.get(key), page.rows.size(), key);
                System.assertEquals(false, page.hasMore, key);
                Set<String> actualKeys = new Set<String>();
                for (
                    SecurityObservatoryController.ScanDetailRow row : page.rows
                ) {
                    actualKeys.add(row.detailKey);
                    System.assertEquals(
                        'LoginHistory',
                        row.sourceObjectApiName,
                        key
                    );
                    System.assertEquals(null, row.sourceRecordId, key);
                    System.assertEquals(null, row.browser, key);
                    System.assertEquals(null, row.platform, key);
                    System.assertEquals(null, row.application, key);
                    System.assertEquals(
                        key == 'logins.unique_user_count' ||
                            key == 'logins.users_with_failed_login_count'
                            ? 'Login User Summary'
                            : 'Login Event',
                        row.detailType,
                        key
                    );
                    System.assertEquals(
                        row.detailType == 'Login Event'
                            ? 'logins.total_attempt_count'
                            : 'logins.unique_user_count',
                        row.metricKey,
                        key
                    );
                }
                System.assertEquals(expectedKeys.get(key), actualKeys, key);
                if (key == 'logins.success_count') {
                    System.assertEquals(
                        'Success Reviewer [redacted]',
                        page.rows[0].subjectName
                    );
                    System.assertEquals(
                        false,
                        JSON.serialize(page).contains(SecurityIpTestInputs.IPV4)
                    );
                }
            }

            SecurityObservatoryController.PagedScanDetailResponse first = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'logins.total_attempt_count',
                null,
                null,
                1
            );
            SecurityObservatoryController.PagedScanDetailResponse second = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'logins.total_attempt_count',
                null,
                first.nextCursor,
                2
            );
            System.assertEquals(true, first.hasMore);
            System.assertEquals(2, second.rows.size());
            System.assertEquals(false, second.hasMore);
            System.assertNotEquals(
                first.rows[0].detailId,
                second.rows[0].detailId
            );
            SecurityObservatoryController.PagedScanDetailResponse search = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'logins.total_attempt_count',
                'Failed Reviewer',
                null,
                25
            );
            System.assertEquals(1, search.rows.size());
            System.assertEquals(
                'login-failed-unknown',
                search.rows[0].detailKey
            );
            System.assertEquals(
                0,
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                        scan.Id,
                        'logins.success_count',
                        'Failed Reviewer',
                        null,
                        25
                    )
                    .rows.size()
            );
            Test.stopTest();
        }
    }

    @IsTest
    static void boundedLoginEvidenceDisclosesEventAndUserGrain() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('l2limit');
        System.runAs(viewer) {
            for (
                String level : new List<String>{
                    'TopIssues',
                    'Balanced',
                    'Everything'
                }
            ) {
                Security_Scan__c scan = createScan(
                    'LOGIN-DETAIL-LIMIT-' + level,
                    level
                );
                insertMetric(
                    scan.Id,
                    'logins.total_attempt_count',
                    'Attempts',
                    7
                );
                insertMetric(scan.Id, 'logins.unique_user_count', 'Users', 4);
                insertMetric(
                    scan.Id,
                    'logins.users_with_failed_login_count',
                    'Failed users',
                    3
                );
                Database.insert(
                    new List<Security_Scan_Detail__c>{
                        buildLoginEvidence(
                            scan.Id,
                            'Login Event',
                            level + '-event',
                            'Failed'
                        ),
                        buildLoginEvidence(
                            scan.Id,
                            'Login User Summary',
                            level + '-user',
                            'Failed'
                        )
                    },
                    AccessLevel.SYSTEM_MODE
                );
                for (
                    String key : new List<String>{
                        'logins.total_attempt_count',
                        'logins.unique_user_count',
                        'logins.users_with_failed_login_count'
                    }
                ) {
                    SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                        scan.Id,
                        key,
                        null,
                        null,
                        25
                    );
                    assertReq077Availability(
                        page,
                        'retention_depth_limited',
                        'retention_depth_reached_by_design'
                    );
                    System.assertEquals(1, page.rows.size(), key);
                    System.assert(
                        page.unavailableReason.contains(
                            key == 'logins.total_attempt_count'
                                ? 'Retained 1 of 7 login events.'
                                : key == 'logins.unique_user_count'
                                      ? 'Retained 1 of 4 user summaries.'
                                      : 'Retained 1 of 3 user summaries.'
                        ),
                        key
                    );
                }
            }
        }
    }

    @IsTest
    static void historicalLoginAggregatesCannotBorrowOrInventEvents() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            'l2history'
        );
        System.runAs(viewer) {
            Security_Scan__c scan = createScan(
                'LOGIN-HISTORICAL',
                'Everything'
            );
            insertMetric(scan.Id, 'logins.failed_count', 'Failed attempts', 2);
            insertMetric(
                scan.Id,
                'logins.users_with_failed_login_count',
                'Failed users',
                1
            );
            Security_Scan_Detail__c oldUser = buildLoginEvidence(
                scan.Id,
                'Failed Login User',
                'old-failed-user',
                'Failed'
            );
            oldUser.MetricKey__c = 'logins.users_with_failed_login_count';
            Database.insert(oldUser, AccessLevel.SYSTEM_MODE);
            SecurityObservatoryController.PagedScanDetailResponse attempts = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'logins.failed_count',
                null,
                null,
                25
            );
            assertReq077Availability(
                attempts,
                'not_retained',
                'no_retained_exact_detail'
            );
            System.assertEquals(0, attempts.rows.size());
            SecurityObservatoryController.PagedScanDetailResponse users = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'logins.users_with_failed_login_count',
                null,
                null,
                25
            );
            assertReq077Availability(
                users,
                'available',
                'exact_retained_detail'
            );
            System.assertEquals(1, users.rows.size());
            System.assertEquals('old-failed-user', users.rows[0].detailKey);

            Security_Scan__c newer = createScan(
                'LOGIN-NEW-USER-GRAIN',
                'Everything'
            );
            insertMetric(
                newer.Id,
                'logins.users_with_failed_login_count',
                'Failed users',
                1
            );
            Security_Scan_Detail__c canonical = buildLoginEvidence(
                newer.Id,
                'Login User Summary',
                'new-success-user',
                'Success'
            );
            Security_Scan_Detail__c old = buildLoginEvidence(
                newer.Id,
                'Failed Login User',
                'stale-failed-user',
                'Failed'
            );
            old.MetricKey__c = 'logins.users_with_failed_login_count';
            Database.insert(
                new List<Security_Scan_Detail__c>{ canonical, old },
                AccessLevel.SYSTEM_MODE
            );
            SecurityObservatoryController.PagedScanDetailResponse noFallback = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                newer.Id,
                'logins.users_with_failed_login_count',
                null,
                null,
                25
            );
            System.assertEquals(0, noFallback.rows.size());
            System.assertNotEquals('available', noFallback.availabilityState);
        }
    }

    private static Security_Scan_Detail__c buildLoginEvidence(
        Id scanId,
        String detailType,
        String detailKey,
        String status
    ) {
        String metricKey = detailType == 'Login Event'
            ? 'logins.total_attempt_count'
            : 'logins.unique_user_count';
        Security_Scan_Detail__c detail = buildScanDetail(
            scanId,
            null,
            metricKey,
            detailType,
            detailKey
        );
        detail.Section__c = 'Logins';
        detail.SourceObjectApiName__c = 'LoginHistory';
        detail.SourceRecordId__c = null;
        detail.SourceRecordName__c = null;
        detail.Status__c = status;
        detail.Browser__c = null;
        detail.Platform__c = null;
        detail.Application__c = null;
        detail.ApiType__c = null;
        detail.LoginType__c = null;
        detail.CountryIso__c = null;
        detail.RiskLevel__c = null;
        detail.Evidence__c = 'Sanitised login evidence.';
        return detail;
    }

    @IsTest
    static void licenceHoldingDetailsExposeRetainedAssignmentEvidence() {
        assertLicenceHoldingAssignmentEvidenceStates(
            'licdet',
            'SEC-DETAIL-LICENCE-ACTIONS',
            'package_licences.tracked_count',
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
            '050',
            'assignment-states'
        );
    }

    @IsTest
    static void permissionSetLicenceHoldingDetailsExposeRetainedAssignmentEvidence() {
        assertLicenceHoldingAssignmentEvidenceStates(
            'licpsl',
            'SEC-DETAIL-LICENCE-PSL',
            'permission_set_licences.total_count',
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
            '0PL',
            'assignment-states-psl'
        );
    }

    @IsTest
    static void salesforceUserLicenceHoldingDetailsExposeRetainedAssignmentEvidence() {
        assertLicenceHoldingAssignmentEvidenceStates(
            'licsfu',
            'SEC-DETAIL-LICENCE-SFU',
            'salesforce_user_licences.total_count',
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
            '100',
            'assignment-states-sfu'
        );
    }

    private static void assertLicenceHoldingAssignmentEvidenceStates(
        String viewerSeed,
        String correlationId,
        String metricKey,
        String family,
        String holdingIdPrefix,
        String stableScanSuffix
    ) {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            viewerSeed
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan(correlationId, 'Everything');
            Map<String, String> holdingNamesById = new Map<String, String>{
                licenceHoldingId(holdingIdPrefix, 1) => 'Complete positive',
                licenceHoldingId(holdingIdPrefix, 2) => 'Incomplete positive',
                licenceHoldingId(holdingIdPrefix, 3) => 'Complete zero',
                licenceHoldingId(holdingIdPrefix, 4) => 'Unavailable',
                licenceHoldingId(holdingIdPrefix, 5) => 'Incomplete zero',
                licenceHoldingId(holdingIdPrefix, 6) => 'Explicit not captured',
                licenceHoldingId(
                    holdingIdPrefix,
                    7
                ) => 'Missing current summary',
                licenceHoldingId(
                    holdingIdPrefix,
                    8
                ) => 'Missing capture status',
                licenceHoldingId(
                    holdingIdPrefix,
                    9
                ) => 'Invalid capture status',
                licenceHoldingId(
                    holdingIdPrefix,
                    10
                ) => 'Contradictory complete count'
            };
            List<Security_Scan_Detail__c> holdingDetails = new List<Security_Scan_Detail__c>();

            for (String currentHoldingId : holdingNamesById.keySet()) {
                holdingDetails.add(
                    buildLicenceHoldingDetail(
                        scan.Id,
                        metricKey,
                        family,
                        currentHoldingId,
                        holdingNamesById.get(currentHoldingId),
                        stableScanSuffix
                    )
                );
            }
            Database.insert(holdingDetails, AccessLevel.SYSTEM_MODE);

            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 1),
                SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE,
                2,
                2
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 2),
                SecurityLicenceAssignmentCaptureService.STATUS_INCOMPLETE,
                1,
                3
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 3),
                SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE,
                0,
                0
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 4),
                SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE,
                0,
                2
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 5),
                SecurityLicenceAssignmentCaptureService.STATUS_INCOMPLETE,
                0,
                2
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 6),
                SecurityLicenceAssignmentCaptureService.STATUS_NOT_CAPTURED,
                0,
                null
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 8),
                null,
                0,
                0
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 9),
                'Invalid status',
                0,
                0
            );
            createAssignmentSummaries(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 10),
                SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE,
                1,
                2
            );
            createLicenceAssignmentRows(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 1),
                2
            );
            createLicenceAssignmentRows(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 2),
                1
            );
            createLicenceAssignmentRows(
                scan.Id,
                family,
                licenceHoldingId(holdingIdPrefix, 10),
                1
            );

            Test.startTest();
            Integer queryCountBefore = Limits.getQueries();
            SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                metricKey,
                null,
                null,
                50
            );
            Integer queryCount = Limits.getQueries() - queryCountBefore;
            Test.stopTest();

            Map<String, SecurityObservatoryController.ScanDetailRow> rowsByHoldingId = new Map<String, SecurityObservatoryController.ScanDetailRow>();
            for (SecurityObservatoryController.ScanDetailRow row : page.rows) {
                rowsByHoldingId.put(row.sourceRecordId, row);
            }

            System.assertEquals('Everything', page.effectiveEvidenceLevel);
            System.assertEquals(10, page.rows.size());
            System.assertEquals(
                4,
                queryCount,
                family +
                ' holding pages must use bounded bulk reads, not one query per row.'
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 1)),
                'Complete',
                2,
                2,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 2)),
                'Incomplete',
                3,
                1,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 3)),
                'Complete',
                0,
                0,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 4)),
                'Unavailable',
                2,
                0,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 5)),
                'Incomplete',
                2,
                0,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 6)),
                'Not captured',
                null,
                0,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 7)),
                'Unavailable',
                null,
                null,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 8)),
                'Unavailable',
                0,
                0,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 9)),
                'Unavailable',
                0,
                0,
                false
            );
            assertAssignmentEvidence(
                rowsByHoldingId.get(licenceHoldingId(holdingIdPrefix, 10)),
                'Unavailable',
                2,
                1,
                false
            );
            System.assertEquals(
                false,
                JSON.serialize(page)
                    .contains('RETAINED_IDENTITY_SECRET_MARKER'),
                family +
                ' holding responses must expose counts only, never retained identities.'
            );
        }
    }

    private static String licenceHoldingId(String prefix, Integer index) {
        return prefix + String.valueOf(index).leftPad(12, '0') + 'AAA';
    }

    @IsTest
    static void salesforceLicenceEmptyPagesDistinguishStates() {
        assertLicenceHoldingEmptyPageStates(
            'salesforce_user_licences.total_count'
        );
    }

    @IsTest
    static void permissionSetLicenceEmptyPagesDistinguishStates() {
        assertLicenceHoldingEmptyPageStates(
            'permission_set_licences.total_count'
        );
    }

    @IsTest
    static void packageLicenceEmptyPagesDistinguishStates() {
        assertLicenceHoldingEmptyPageStates('package_licences.tracked_count');
    }

    private static void assertLicenceHoldingEmptyPageStates(String metricKey) {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'licstate'
        );

        System.runAs(viewerUser) {
            Security_Scan__c topIssues = createScan(
                'SEC-DETAIL-LIC-TOP-' + metricKey,
                'TopIssues'
            );
            Security_Scan__c trueZero = createScan(
                'SEC-DETAIL-LIC-ZERO-' + metricKey,
                'TopIssues'
            );
            Security_Scan__c notAssessed = createScan(
                'SEC-DETAIL-LIC-MISSING-' + metricKey,
                'TopIssues'
            );
            Security_Scan__c unavailable = createScan(
                'SEC-DETAIL-LIC-ERROR-' + metricKey,
                'Everything'
            );
            Security_Scan__c scannerError = createScan(
                'SEC-DETAIL-LIC-SCANNER-' + metricKey,
                'TopIssues'
            );
            Security_Scan__c balancedMismatch = createScan(
                'SEC-DETAIL-LIC-BAL-MISSING-' + metricKey,
                'Balanced'
            );
            Security_Scan__c balancedRetained = createScan(
                'SEC-DETAIL-LIC-BAL-ROWS-' + metricKey,
                'Balanced'
            );
            Security_Scan__c everythingMismatch = createScan(
                'SEC-DETAIL-LIC-ALL-MISSING-' + metricKey,
                'Everything'
            );
            Security_Scan__c everythingRetained = createScan(
                'SEC-DETAIL-LIC-ALL-ROWS-' + metricKey,
                'Everything'
            );
            insertMetric(topIssues.Id, metricKey, 'Licence holdings', 2);
            insertMetric(trueZero.Id, metricKey, 'Licence holdings', 0);
            insertMetric(unavailable.Id, metricKey, 'Licence holdings', -1);
            insertMetric(balancedMismatch.Id, metricKey, 'Licence holdings', 2);
            insertMetric(balancedRetained.Id, metricKey, 'Licence holdings', 1);
            insertMetric(
                everythingMismatch.Id,
                metricKey,
                'Licence holdings',
                2
            );
            insertMetric(
                everythingRetained.Id,
                metricKey,
                'Licence holdings',
                1
            );
            String family = metricKey.startsWith('package_')
                ? SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
                : metricKey.startsWith('permission_set_')
                      ? SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
                      : SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER;
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildLicenceHoldingDetail(
                        balancedRetained.Id,
                        metricKey,
                        family,
                        licenceHoldingId('050', 1),
                        'Balanced holding',
                        'balanced-' + family
                    ),
                    buildLicenceHoldingDetail(
                        everythingRetained.Id,
                        metricKey,
                        family,
                        licenceHoldingId('050', 2),
                        'Everything holding',
                        'everything-' + family
                    )
                },
                AccessLevel.SYSTEM_MODE
            );
            Security_Scan_Detail__c scannerStatus = buildScanDetail(
                scannerError.Id,
                null,
                'scanner_family.' +
                    metricKey.substring(0, metricKey.indexOf('.')) +
                    '.status',
                'Scanner Family Evidence Status',
                'licence-scanner-error-' + metricKey
            );
            scannerStatus.Section__c = 'Scanner Status';
            scannerStatus.Status__c = SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR;
            scannerStatus.ApiType__c = 'source_unavailable';
            scannerStatus.SubjectUser__c = null;
            scannerStatus.SubjectUsername__c = null;
            scannerStatus.SubjectName__c = null;
            scannerStatus.UserActive__c = false;
            scannerStatus.SourceObjectApiName__c = 'ScannerFamily';
            scannerStatus.SourceRecordId__c = null;
            scannerStatus.SourceRecordName__c = 'Licence scanner';
            Database.insert(scannerStatus, AccessLevel.SYSTEM_MODE);

            SecurityObservatoryController.PagedScanDetailResponse topPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                topIssues.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse zeroPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                trueZero.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse missingPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                notAssessed.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse errorPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                unavailable.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse scannerErrorPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scannerError.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse balancedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                balancedMismatch.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse balancedRetainedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                balancedRetained.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse everythingPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                everythingMismatch.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse everythingRetainedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                everythingRetained.Id,
                metricKey,
                null,
                null,
                25
            );

            System.assertEquals(
                'not_retained',
                topPage.availabilityState,
                metricKey
            );
            System.assertEquals(
                'no_retained_exact_detail',
                topPage.availabilityReasonCode
            );
            System.assert(
                topPage.unavailableReason.contains(
                    'not retained at this evidence level'
                )
            );
            System.assertEquals('TopIssues', topPage.effectiveEvidenceLevel);
            System.assertEquals(0, topPage.rows.size());
            System.assertEquals(
                'available',
                zeroPage.availabilityState,
                metricKey
            );
            System.assertEquals(
                'not_assessed',
                missingPage.availabilityState,
                metricKey
            );
            System.assertEquals(
                'unavailable',
                errorPage.availabilityState,
                metricKey
            );
            System.assertEquals(
                'unavailable',
                scannerErrorPage.availabilityState,
                metricKey
            );
            System.assertEquals(
                'unavailable',
                balancedPage.availabilityState,
                metricKey
            );
            System.assertEquals(
                'retained_detail_mismatch',
                balancedPage.availabilityReasonCode
            );
            System.assertEquals(
                'available',
                balancedRetainedPage.availabilityState
            );
            System.assertEquals(1, balancedRetainedPage.rows.size());
            System.assertEquals(
                'unavailable',
                everythingPage.availabilityState,
                metricKey
            );
            System.assertEquals(
                'retained_detail_mismatch',
                everythingPage.availabilityReasonCode
            );
            System.assertEquals(
                'available',
                everythingRetainedPage.availabilityState
            );
            System.assertEquals(1, everythingRetainedPage.rows.size());
        }
    }

    @IsTest
    static void licenceHoldingDetailsUseTheSelectedScansStampedLevel() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'liclvl'
        );

        System.runAs(viewerUser) {
            String metricKey = 'package_licences.tracked_count';
            String holdingId = '050000000000011AAA';
            Security_Scan__c topIssuesScan = createScan(
                'SEC-DETAIL-LICENCE-TOP',
                'TopIssues'
            );
            Security_Scan__c balancedScan = createScan(
                'SEC-DETAIL-LICENCE-BALANCED',
                'Balanced'
            );
            Security_Scan__c blankLegacyScan = createScan(
                'SEC-DETAIL-LICENCE-BLANK',
                null
            );
            Security_Scan__c everythingLegacyScan = createScan(
                'SEC-DETAIL-LICENCE-LEGACY',
                'Everything'
            );
            Security_Scan__c otherEvidenceScan = createScan(
                'SEC-DETAIL-LICENCE-OTHER-EVIDENCE',
                'Everything'
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildLicenceHoldingDetail(
                        topIssuesScan.Id,
                        metricKey,
                        holdingId,
                        'TopIssues holding',
                        'stamped-top'
                    ),
                    buildLicenceHoldingDetail(
                        balancedScan.Id,
                        metricKey,
                        holdingId,
                        'Balanced holding',
                        'stamped-balanced'
                    ),
                    buildLicenceHoldingDetail(
                        blankLegacyScan.Id,
                        metricKey,
                        holdingId,
                        'Blank legacy holding',
                        'stamped-blank'
                    ),
                    buildLicenceHoldingDetail(
                        everythingLegacyScan.Id,
                        metricKey,
                        holdingId,
                        'Everything legacy holding',
                        'stamped-everything'
                    )
                },
                AccessLevel.SYSTEM_MODE
            );
            createAssignmentSummaries(
                otherEvidenceScan.Id,
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                holdingId,
                SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE,
                1,
                1
            );
            createLicenceAssignmentRows(
                otherEvidenceScan.Id,
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                holdingId,
                1
            );

            Test.startTest();
            Integer topIssuesQueryCountBefore = Limits.getQueries();
            SecurityObservatoryController.PagedScanDetailResponse topIssuesPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                topIssuesScan.Id,
                metricKey,
                null,
                null,
                25
            );
            Integer topIssuesQueryCount =
                Limits.getQueries() - topIssuesQueryCountBefore;
            Integer balancedQueryCountBefore = Limits.getQueries();
            SecurityObservatoryController.PagedScanDetailResponse balancedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                balancedScan.Id,
                metricKey,
                null,
                null,
                25
            );
            Integer balancedQueryCount =
                Limits.getQueries() - balancedQueryCountBefore;
            Integer blankLegacyQueryCountBefore = Limits.getQueries();
            SecurityObservatoryController.PagedScanDetailResponse blankLegacyPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                blankLegacyScan.Id,
                metricKey,
                null,
                null,
                25
            );
            Integer blankLegacyQueryCount =
                Limits.getQueries() - blankLegacyQueryCountBefore;
            Integer everythingLegacyQueryCountBefore = Limits.getQueries();
            SecurityObservatoryController.PagedScanDetailResponse everythingLegacyPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                everythingLegacyScan.Id,
                metricKey,
                null,
                null,
                25
            );
            Integer everythingLegacyQueryCount =
                Limits.getQueries() - everythingLegacyQueryCountBefore;
            Test.stopTest();

            System.assertEquals(
                'TopIssues',
                topIssuesPage.effectiveEvidenceLevel
            );
            assertAssignmentEvidence(
                topIssuesPage.rows[0],
                'Not captured',
                null,
                0,
                false
            );
            System.assertEquals(
                'Balanced',
                balancedPage.effectiveEvidenceLevel
            );
            System.assertEquals('available', balancedPage.availabilityState);
            assertAssignmentEvidence(
                balancedPage.rows[0],
                'Not captured',
                null,
                0,
                false
            );
            System.assertEquals(null, blankLegacyPage.effectiveEvidenceLevel);
            assertAssignmentEvidence(
                blankLegacyPage.rows[0],
                'Not captured',
                null,
                0,
                true
            );
            System.assertEquals(
                'Everything',
                everythingLegacyPage.effectiveEvidenceLevel
            );
            System.assertEquals(
                'available',
                everythingLegacyPage.availabilityState
            );
            assertAssignmentEvidence(
                everythingLegacyPage.rows[0],
                'Not captured',
                null,
                0,
                true
            );
            System.assertEquals(
                2,
                topIssuesQueryCount,
                'TopIssues must stop after the retained detail and selected-scan stamp queries.'
            );
            System.assertEquals(
                2,
                balancedQueryCount,
                'Balanced must stop after the retained detail and selected-scan stamp queries.'
            );
            System.assertEquals(
                2,
                blankLegacyQueryCount,
                'A scan without a stamped level must stop before retained assignment identity queries.'
            );
            System.assertEquals(
                5,
                everythingLegacyQueryCount,
                'Everything may use only the bounded retained summary, retained identity-count, and scan-summary queries after the base reads.'
            );
        }
    }

    @IsTest
    static void frozenAndSystemAdminDetailsIncludeActiveAndInactiveRetainedUsers() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c frozenExact = createRetainedMetricAvailabilityScan(
                'SEC-DETAIL-FROZEN-EXACT',
                'Balanced',
                'users.frozen_count',
                'Frozen users',
                'Frozen User',
                2,
                2,
                'user_security',
                'User Security',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed',
                true
            );
            Security_Scan__c systemAdminExact = createRetainedMetricAvailabilityScan(
                'SEC-DETAIL-SYSTEM-ADMIN-EXACT',
                'Balanced',
                'users.system_admin_count',
                'System administrators',
                'System Administrator User',
                2,
                2,
                'user_security',
                'User Security',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed',
                true
            );
            Security_Scan__c frozenMismatch = createRetainedMetricAvailabilityScan(
                'SEC-DETAIL-FROZEN-MISMATCH',
                'Balanced',
                'users.frozen_count',
                'Frozen users',
                'Frozen User',
                3,
                2,
                'user_security',
                'User Security',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed',
                true
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse frozenExactPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                frozenExact.Id,
                'users.frozen_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse systemAdminExactPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                systemAdminExact.Id,
                'users.system_admin_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse frozenMismatchPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                frozenMismatch.Id,
                'users.frozen_count',
                null,
                null,
                25
            );
            Test.stopTest();

            for (
                SecurityObservatoryController.PagedScanDetailResponse exactPage : new List<SecurityObservatoryController.PagedScanDetailResponse>{
                    frozenExactPage,
                    systemAdminExactPage
                }
            ) {
                assertReq077Availability(
                    exactPage,
                    'available',
                    'exact_retained_detail'
                );
                System.assertEquals(2, exactPage.rows.size());
                System.assertEquals(2, exactPage.returnedCount);
                Set<Boolean> retainedActiveStates = new Set<Boolean>();
                for (
                    SecurityObservatoryController.ScanDetailRow row : exactPage.rows
                ) {
                    retainedActiveStates.add(row.userActive);
                    System.assertEquals('User', row.sourceObjectApiName);
                }
                System.assertEquals(
                    new Set<Boolean>{ true, false },
                    retainedActiveStates,
                    'Both active and inactive retained users must remain visible for these exact metrics.'
                );
            }
            System.assertEquals(
                new Set<String>{ 'Frozen User' },
                new Set<String>{ frozenExactPage.rows[0].detailType },
                'Frozen-user detail must use only the exact retained classification.'
            );
            System.assertEquals(
                new Set<String>{ 'System Administrator User' },
                new Set<String>{ systemAdminExactPage.rows[0].detailType },
                'System-administrator detail must use only the exact retained classification.'
            );
            assertReq077Availability(
                frozenMismatchPage,
                'unavailable',
                'retained_detail_mismatch'
            );
            System.assertEquals(0, frozenMismatchPage.rows.size());
        }
    }

    @IsTest
    static void apiAccessDetailReconciliationIsExactDepthLimitedOrUnavailable() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            String metricKey = 'api_access.users_with_api_enabled_count';
            Security_Scan__c balancedExact = createRetainedMetricAvailabilityScan(
                'SEC-DETAIL-API-ACCESS-EXACT',
                'Balanced',
                metricKey,
                'API enabled users',
                'API Enabled User',
                3,
                3,
                'api_access',
                'API Access',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed',
                false
            );
            Security_Scan__c topIssuesLimited = createRetainedMetricAvailabilityScan(
                'SEC-DETAIL-API-ACCESS-LIMITED',
                'TopIssues',
                metricKey,
                'API enabled users',
                'API Enabled User',
                40,
                25,
                'api_access',
                'API Access',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                false
            );
            Security_Scan__c scannerError = createRetainedMetricAvailabilityScan(
                'SEC-DETAIL-API-ACCESS-ERROR',
                'Balanced',
                metricKey,
                'API enabled users',
                'API Enabled User',
                3,
                3,
                'api_access',
                'API Access',
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                'source_query_failed',
                false
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse balancedExactPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                balancedExact.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse topIssuesLimitedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                topIssuesLimited.Id,
                metricKey,
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse scannerErrorPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scannerError.Id,
                metricKey,
                null,
                null,
                25
            );
            Test.stopTest();

            assertReq077Availability(
                balancedExactPage,
                'available',
                'exact_retained_detail'
            );
            System.assertEquals(3, balancedExactPage.rows.size());
            assertReq077Availability(
                topIssuesLimitedPage,
                'retention_depth_limited',
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            System.assertEquals(0, topIssuesLimitedPage.rows.size());
            assertReq077Availability(
                scannerErrorPage,
                'unavailable',
                'scanner_family_unavailable'
            );
            System.assertEquals(0, scannerErrorPage.rows.size());
        }
    }

    @IsTest
    static void sourceVisibilityLimitedTopIssuesKeepsPersistedRetentionDepthExplanation() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvis'
        );
        System.runAs(viewerUser) {
            Security_Scan__c scan = createReq077AvailabilityScan(
                'SEC-DETAIL-SOURCE-LIMITED-DEPTH',
                'TopIssues',
                40,
                SecurityObservatoryExposurePolicy.TOP_ISSUES_RETAINED_ROW_CAP,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'source_visibility_limited'
            );
            Security_Scan__c sourceLimitedWithoutDepth = createReq077AvailabilityScan(
                'SEC-DETAIL-SOURCE-LIMITED-WITHOUT-DEPTH',
                'TopIssues',
                2,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'source_visibility_limited'
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'identity.mfa_sensitive_permission_count',
                null,
                null,
                25
            );
            SecurityObservatoryController.PagedScanDetailResponse sourceLimitedWithoutDepthPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                sourceLimitedWithoutDepth.Id,
                'identity.mfa_sensitive_permission_count',
                null,
                null,
                25
            );
            Test.stopTest();

            assertReq077Availability(
                page,
                'retention_depth_limited',
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            System.assertEquals(0, page.rows.size());
            System.assert(page.unavailableReason.contains('Top Issues'));
            System.assert(
                page.unavailableReason.contains(
                    'caller-visible source evidence may still be incomplete'
                ),
                'A retention-depth explanation must not imply complete organisation-wide source visibility.'
            );
            assertReq077Availability(
                sourceLimitedWithoutDepthPage,
                'unavailable',
                'retained_detail_mismatch'
            );
            System.assert(
                !sourceLimitedWithoutDepthPage.unavailableReason.contains(
                    'Top Issues'
                ) &&
                !sourceLimitedWithoutDepthPage.unavailableReason.contains(
                    'retention'
                ),
                'Source visibility alone must not be treated as proof of a Top Issues retention-depth limit.'
            );
        }
    }

    @IsTest
    static void req077DetailAvailabilityProvesTopIssuesDepthAndPreservesOtherLevels() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c topExact = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-TOP-EXACT',
                'TopIssues',
                1,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            Security_Scan__c topLimited = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-TOP-LIMITED',
                'TopIssues',
                2,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            Security_Scan__c topUnproven = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-TOP-UNPROVEN',
                'TopIssues',
                2,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            Security_Scan__c topInvalidFamilyState = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-TOP-INVALID-FAMILY-STATE',
                'TopIssues',
                2,
                1,
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            Security_Scan__c topOverRetained = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-TOP-OVER-RETAINED',
                'TopIssues',
                2,
                3,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            Security_Scan__c balancedExact = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-BALANCED-EXACT',
                'Balanced',
                1,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            Security_Scan__c everythingExact = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-EVERYTHING-EXACT',
                'Everything',
                1,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            Security_Scan__c balancedMismatch = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-BALANCED-MISMATCH',
                'Balanced',
                2,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            Security_Scan__c everythingMismatch = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-EVERYTHING-MISMATCH',
                'Everything',
                2,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            Security_Scan__c scannerError = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-SCANNER-ERROR',
                'TopIssues',
                1,
                1,
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                'source_query_failed'
            );

            Test.startTest();
            SecurityObservatoryController.PagedScanDetailResponse topExactPage = getReq077AvailabilityPage(
                topExact.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse topLimitedPage = getReq077AvailabilityPage(
                topLimited.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse topUnprovenPage = getReq077AvailabilityPage(
                topUnproven.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse topInvalidFamilyStatePage = getReq077AvailabilityPage(
                topInvalidFamilyState.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse topOverRetainedPage = getReq077AvailabilityPage(
                topOverRetained.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse balancedExactPage = getReq077AvailabilityPage(
                balancedExact.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse everythingExactPage = getReq077AvailabilityPage(
                everythingExact.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse balancedMismatchPage = getReq077AvailabilityPage(
                balancedMismatch.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse everythingMismatchPage = getReq077AvailabilityPage(
                everythingMismatch.Id
            );
            SecurityObservatoryController.PagedScanDetailResponse scannerErrorPage = getReq077AvailabilityPage(
                scannerError.Id
            );
            Test.stopTest();

            assertReq077Availability(
                topExactPage,
                'available',
                'exact_retained_detail'
            );
            assertReq077Availability(
                balancedExactPage,
                'available',
                'exact_retained_detail'
            );
            assertReq077Availability(
                everythingExactPage,
                'available',
                'exact_retained_detail'
            );
            assertReq077Availability(
                topLimitedPage,
                'retention_depth_limited',
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );
            System.assertEquals(0, topLimitedPage.rows.size());
            System.assertEquals(
                'Retained detail is limited by Top Issues. Run Balanced or Everything to review the complete affected-item list.',
                topLimitedPage.unavailableReason
            );
            System.assertEquals(
                false,
                topLimitedPage.unavailableReason.contains(
                    String.valueOf(topLimited.Id)
                )
            );
            System.assertEquals(
                false,
                topLimitedPage.unavailableReason.toLowerCase()
                    .contains('select ')
            );

            for (
                SecurityObservatoryController.PagedScanDetailResponse mismatchPage : new List<SecurityObservatoryController.PagedScanDetailResponse>{
                    topUnprovenPage,
                    topInvalidFamilyStatePage,
                    topOverRetainedPage,
                    balancedMismatchPage,
                    everythingMismatchPage
                }
            ) {
                assertReq077Availability(
                    mismatchPage,
                    'unavailable',
                    'retained_detail_mismatch'
                );
                System.assertNotEquals(
                    SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                    mismatchPage.availabilityReasonCode
                );
                System.assertEquals(
                    false,
                    mismatchPage.unavailableReason.contains('Top Issues')
                );
            }
            assertReq077Availability(
                scannerErrorPage,
                'unavailable',
                'scanner_family_unavailable'
            );
            System.assertEquals(0, scannerErrorPage.rows.size());
        }
    }

    @IsTest
    static void req077DashboardAvailabilityReconcilesMetricsInOneBulkQuery() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'detvw'
        );

        System.runAs(viewerUser) {
            Security_Scan__c scan = createReq077AvailabilityScan(
                'SEC-DETAIL-REQ077-BULK',
                'TopIssues',
                1,
                1,
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            insertMetric(
                scan.Id,
                'identity.policy_drift_count',
                'Identity policy drift users',
                1
            );
            Security_Scan_Detail__c driftDetail = buildVisibilityDetail(
                scan.Id,
                'identity.policy_drift_count',
                'Identity Policy Drift User',
                'req077-bulk-drift-detail',
                true,
                'User'
            );
            Database.insert(driftDetail, AccessLevel.SYSTEM_MODE);

            List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatuses = SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scan.Id
            );
            SecurityObservatoryController.MetricRow mfaMetric = new SecurityObservatoryController.MetricRow();
            mfaMetric.metricKey = 'identity.mfa_sensitive_permission_count';
            mfaMetric.numberValue = 1;
            SecurityObservatoryController.MetricRow driftMetric = new SecurityObservatoryController.MetricRow();
            driftMetric.metricKey = 'identity.policy_drift_count';
            driftMetric.numberValue = 1;
            List<SecurityObservatoryController.MetricRow> metricRows = new List<SecurityObservatoryController.MetricRow>{
                mfaMetric,
                driftMetric
            };

            Test.startTest();
            Integer queriesBefore = Limits.getQueries();
            SecurityObservatoryDetailReadService.applyMetricDetailAvailability(
                scan.Id,
                'TopIssues',
                metricRows,
                familyStatuses
            );
            Integer queryCount = Limits.getQueries() - queriesBefore;
            Test.stopTest();

            System.assertEquals(
                1,
                queryCount,
                'All displayed exact-detail metrics must reconcile through one grouped count query.'
            );
            for (
                SecurityObservatoryController.MetricRow metricRow : metricRows
            ) {
                System.assertEquals(
                    'available',
                    metricRow.detailAvailabilityState
                );
                System.assertEquals(
                    'exact_retained_detail',
                    metricRow.detailAvailabilityReasonCode
                );
            }
        }
    }

    @IsTest
    static void directScanDetailAvailabilityUsesTwoBoundedVisibleCounts() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dirvw'
        );
        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan(
                'SEC-DETAIL-DIRECT-BULK',
                'Balanced'
            );
            Map<String, String> sourceByKey = new Map<String, String>{
                'namedcredential.total_count' => 'NamedCredential',
                'external_endpoints.remote_site_settings_count' => 'RemoteProxy',
                'external_endpoints.broad_origin_or_csp_count' => 'CorsWhitelistEntry',
                'site.total_count' => 'Site',
                'experiencecloud.network_count' => 'Network',
                'setup_audit.changes_7_days_count' => 'SetupAuditTrail',
                'certificate.total_count' => 'Certificate',
                'healthcheck.risk_count' => 'SecurityHealthCheckRisks',
                'healthcheck.informational_review_count' => 'SecurityHealthCheckRisks'
            };
            Map<String, String> typeByKey = new Map<String, String>{
                'namedcredential.total_count' => 'Named Credential Inventory',
                'external_endpoints.remote_site_settings_count' => 'Remote Site Setting Endpoint',
                'external_endpoints.broad_origin_or_csp_count' => 'Broad Cross-Origin Resource Sharing or Content Security Policy Entry',
                'site.total_count' => 'Site Inventory',
                'experiencecloud.network_count' => 'Experience Cloud Network',
                'setup_audit.changes_7_days_count' => 'Setup Change',
                'certificate.total_count' => 'Certificate Inventory',
                'healthcheck.risk_count' => 'Health Check Risk',
                'healthcheck.informational_review_count' => 'Health Check Informational Review'
            };
            Set<String> staticPermissionRiskKeys = new Set<String>{
                'permission_risk.high_risk_permission_set_count',
                'permission_risk.high_risk_assignment_count',
                'permission_risk.high_risk_profile_grant_count',
                'permission_risk.high_risk_permission_set_assignment_count',
                'permission_risk.high_risk_permission_set_group_assignment_count',
                'permission_risk.permission_set_group_visibility_gap_count'
            };
            Set<String> staticUnpinnedEndpointKeys = new Set<String>{
                'external_endpoints.hard_coded_apex_endpoint_count',
                'external_endpoints.non_named_credential_endpoint_count',
                'external_endpoints.http_endpoint_count'
            };
            List<SecurityObservatoryController.MetricRow> metricRows = new List<SecurityObservatoryController.MetricRow>();
            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
            for (String metricKey : sourceByKey.keySet()) {
                insertMetric(scan.Id, metricKey, metricKey, 1);
                SecurityObservatoryController.MetricRow metricRow = new SecurityObservatoryController.MetricRow();
                metricRow.metricKey = metricKey;
                metricRow.numberValue = 1;
                metricRows.add(metricRow);
                details.add(
                    buildVisibilityDetail(
                        scan.Id,
                        metricKey,
                        typeByKey.get(metricKey),
                        'direct-' + metricKey,
                        false,
                        sourceByKey.get(metricKey)
                    )
                );
            }
            for (String metricKey : staticPermissionRiskKeys) {
                insertMetric(scan.Id, metricKey, metricKey, 1);
                SecurityObservatoryController.MetricRow metricRow = new SecurityObservatoryController.MetricRow();
                metricRow.metricKey = metricKey;
                metricRow.numberValue = 1;
                metricRows.add(metricRow);
            }
            for (String metricKey : staticUnpinnedEndpointKeys) {
                SecurityObservatoryController.MetricRow metricRow = new SecurityObservatoryController.MetricRow();
                metricRow.metricKey = metricKey;
                metricRow.numberValue = 1;
                metricRows.add(metricRow);
            }
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    'permission_risk.high_risk_permission_set_count',
                    'High Risk Permission Set',
                    'permission-risk-remains-static',
                    true,
                    'PermissionSet'
                )
            );
            Security_Scan_Detail__c availabilityOnly = buildVisibilityDetail(
                scan.Id,
                'namedcredential.total_count',
                'Named Credential Availability',
                'direct-availability-not-inventory',
                true,
                'NamedCredential'
            );
            details.add(availabilityOnly);
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    'site.total_count',
                    'Site Inventory',
                    'wrong-source-site-inventory',
                    true,
                    'Network'
                )
            );
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    'data_exfiltration.high_risk_permission_users_count',
                    'High Risk Data Permission User',
                    'direct-wrong-grain-permission-source',
                    true,
                    'User'
                )
            );
            Database.insert(details, AccessLevel.SYSTEM_MODE);
            insertDirectFamilyStatus(
                scan.Id,
                'named_credentials',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            insertDirectFamilyStatus(
                scan.Id,
                'external_endpoints',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            insertDirectFamilyStatus(
                scan.Id,
                'site_exposure',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            insertDirectFamilyStatus(
                scan.Id,
                'setup_audit',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            insertDirectFamilyStatus(
                scan.Id,
                'certificates',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );
            insertDirectFamilyStatus(
                scan.Id,
                'health_check',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                'metrics_observed'
            );

            SecurityObservatoryController.MetricRow wrongGrain = new SecurityObservatoryController.MetricRow();
            wrongGrain.metricKey = 'data_exfiltration.high_risk_permission_users_count';
            wrongGrain.numberValue = 1;
            metricRows.add(wrongGrain);
            List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> familyStatuses = SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scan.Id
            );

            Test.startTest();
            Integer queriesBefore = Limits.getQueries();
            SecurityObservatoryDetailReadService.applyMetricDetailAvailability(
                scan.Id,
                'Balanced',
                metricRows,
                familyStatuses
            );
            Integer queryCount = Limits.getQueries() - queriesBefore;
            Test.stopTest();

            System.assertEquals(
                2,
                queryCount,
                'Direct scan-detail keys must share two USER_MODE grouped counts regardless of key count.'
            );
            for (
                SecurityObservatoryController.MetricRow metricRow : metricRows
            ) {
                if (
                    metricRow.metricKey == wrongGrain.metricKey ||
                    staticPermissionRiskKeys.contains(metricRow.metricKey) ||
                    staticUnpinnedEndpointKeys.contains(metricRow.metricKey)
                ) {
                    System.assertEquals(
                        null,
                        metricRow.detailAvailabilityState,
                        'Unreconciled metrics must remain unclassified.'
                    );
                } else if (
                    metricRow.metricKey == 'namedcredential.total_count' ||
                    metricRow.metricKey == 'site.total_count'
                ) {
                    System.assertEquals(
                        'unavailable',
                        metricRow.detailAvailabilityState,
                        'Contradictory type or source evidence cannot prove inventory.'
                    );
                } else {
                    System.assertEquals(
                        'available',
                        metricRow.detailAvailabilityState,
                        metricRow.metricKey
                    );
                    System.assertEquals(
                        'exact_retained_detail',
                        metricRow.detailAvailabilityReasonCode
                    );
                }
            }
            SecurityObservatoryController.PagedScanDetailResponse namedPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'namedcredential.total_count',
                null,
                null,
                25
            );
            assertReq077Availability(
                namedPage,
                'unavailable',
                'retained_detail_mismatch'
            );
            System.assertEquals(0, namedPage.rows.size());
            SecurityObservatoryController.PagedScanDetailResponse endpointPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'external_endpoints.remote_site_settings_count',
                null,
                null,
                25
            );
            assertReq077Availability(
                endpointPage,
                'available',
                'exact_retained_detail'
            );
            System.assertEquals(1, endpointPage.rows.size());
        }
    }

    @IsTest
    static void directScanDetailAvailabilityIsExactOnlyEvenWithRetentionReason() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'dirst'
        );
        System.runAs(viewerUser) {
            Security_Scan__c scan = createScan(
                'SEC-DETAIL-DIRECT-STATES',
                'TopIssues'
            );
            insertMetric(
                scan.Id,
                'namedcredential.total_count',
                'Named Credentials',
                1
            );
            insertMetric(
                scan.Id,
                'namedcredential.external_credential_count',
                'External Credentials',
                3
            );
            insertMetric(
                scan.Id,
                'namedcredential.anonymous_count',
                'Anonymous',
                1
            );
            insertMetric(
                scan.Id,
                'namedcredential.merge_fields_header_count',
                'Header merge',
                1
            );
            insertMetric(
                scan.Id,
                'namedcredential.merge_fields_body_count',
                'Body merge',
                0
            );
            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    'namedcredential.total_count',
                    'Named Credential Inventory',
                    'direct-exact',
                    true,
                    'NamedCredential'
                )
            );
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    'namedcredential.external_credential_count',
                    'External Credential Inventory',
                    'direct-shortfall',
                    true,
                    'ExternalCredential'
                )
            );
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    'namedcredential.external_credential_count',
                    'External Credential Inventory',
                    'direct-shortfall-second',
                    true,
                    'ExternalCredential'
                )
            );
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    'namedcredential.anonymous_count',
                    'Anonymous Named Credential',
                    'direct-mismatch-1',
                    true,
                    'NamedCredential'
                )
            );
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    'namedcredential.anonymous_count',
                    'Anonymous Named Credential',
                    'direct-mismatch-2',
                    true,
                    'NamedCredential'
                )
            );
            Database.insert(details, AccessLevel.SYSTEM_MODE);
            insertDirectFamilyStatus(
                scan.Id,
                'named_credentials',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN
            );

            Test.startTest();
            assertReq077Availability(
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    scan.Id,
                    'namedcredential.total_count',
                    null,
                    null,
                    25
                ),
                'available',
                'exact_retained_detail'
            );
            SecurityObservatoryController.PagedScanDetailResponse shortfallPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'namedcredential.external_credential_count',
                null,
                null,
                25
            );
            assertReq077Availability(
                shortfallPage,
                'unavailable',
                'retained_detail_mismatch'
            );
            System.assertEquals(
                0,
                shortfallPage.rows.size(),
                'A partial retained population cannot be presented as complete.'
            );
            SecurityObservatoryController.PagedScanDetailResponse pagedShortfall = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'namedcredential.external_credential_count',
                null,
                null,
                1
            );
            assertReq077Availability(
                pagedShortfall,
                'unavailable',
                'retained_detail_mismatch'
            );
            System.assertEquals(false, pagedShortfall.hasMore);
            assertReq077Availability(
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    scan.Id,
                    'namedcredential.anonymous_count',
                    null,
                    null,
                    25
                ),
                'unavailable',
                'retained_detail_mismatch'
            );
            assertReq077Availability(
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    scan.Id,
                    'namedcredential.merge_fields_header_count',
                    null,
                    null,
                    25
                ),
                'not_retained',
                'no_retained_exact_detail'
            );
            SecurityObservatoryController.PagedScanDetailResponse zeroPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'namedcredential.merge_fields_body_count',
                null,
                null,
                25
            );
            assertReq077Availability(
                zeroPage,
                'available',
                'exact_retained_detail'
            );
            System.assertEquals(0, zeroPage.rows.size());
            SecurityObservatoryController.PagedScanDetailResponse searchPage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'namedcredential.external_credential_count',
                'unmatched search',
                null,
                1
            );
            assertReq077Availability(
                searchPage,
                'unavailable',
                'retained_detail_mismatch'
            );
            System.assertEquals(
                0,
                searchPage.rows.size(),
                'Search must not change the unfiltered availability state.'
            );
            Test.stopTest();

            Security_Scan__c failed = createScan(
                'SEC-DETAIL-DIRECT-UNAVAILABLE',
                'Balanced'
            );
            insertMetric(failed.Id, 'site.total_count', 'Sites', 1);
            Database.insert(
                buildVisibilityDetail(
                    failed.Id,
                    'site.total_count',
                    'Site Inventory',
                    'direct-failed-row',
                    true,
                    'Site'
                ),
                AccessLevel.SYSTEM_MODE
            );
            insertDirectFamilyStatus(
                failed.Id,
                'site_exposure',
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                'source_query_failed'
            );
            assertReq077Availability(
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    failed.Id,
                    'site.total_count',
                    null,
                    null,
                    25
                ),
                'unavailable',
                'scanner_family_unavailable'
            );
        }
    }

    @IsTest
    static void sessionRoutesUseCanonicalEventsDistinctUsersPagingAndSearch() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            's2routes'
        );
        System.runAs(viewer) {
            Security_Scan__c scan = createScan(
                'SESSION-DETAIL-ROUTES',
                'Everything'
            );
            Map<String, Integer> expected = new Map<String, Integer>{
                'sessions.active_count' => 3,
                'sessions.unique_user_count' => 1,
                'sessions.low_security_count' => 1,
                'sessions.standard_security_count' => 2,
                'sessions.oauth_count' => 1,
                'sessions.api_count' => 1,
                'sessions.aura_count' => 1,
                'sessions.unknown_source_count' => 1,
                'sessions.salesforce_ip_count' => 1,
                'sessions.external_source_count' => 1,
                'sessions.inactive_user_current_session_count' => 1
            };
            for (String key : expected.keySet())
                insertMetric(scan.Id, key, key, expected.get(key));
            List<Security_Scan_Detail__c> rows = new List<Security_Scan_Detail__c>{
                buildSessionEvidence(
                    scan.Id,
                    'Session Event',
                    's2-api',
                    'API',
                    'LOW',
                    'External',
                    true
                ),
                buildSessionEvidence(
                    scan.Id,
                    'Session Event',
                    's2-oauth',
                    'Oauth2',
                    'STANDARD',
                    'Salesforce',
                    true
                ),
                buildSessionEvidence(
                    scan.Id,
                    'Session Event',
                    's2-aura',
                    'Aura',
                    'STANDARD',
                    'Unknown',
                    false
                ),
                buildSessionEvidence(
                    scan.Id,
                    'User With Active Sessions',
                    's2-user',
                    null,
                    null,
                    null,
                    true
                ),
                buildSessionEvidence(
                    scan.Id,
                    'Inactive User Current Session',
                    's2-inactive',
                    'Aura',
                    'STANDARD',
                    'Unknown',
                    false
                ),
                buildSessionEvidence(
                    scan.Id,
                    'Unrelated summary',
                    's2-unrelated',
                    'API',
                    'LOW',
                    'External',
                    true
                ),
                buildSessionFamilyStatus(
                    scan.Id,
                    'observed',
                    'metrics_observed'
                )
            };
            Database.insert(rows, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            for (String key : expected.keySet()) {
                SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    scan.Id,
                    key,
                    null,
                    null,
                    50
                );
                assertReq077Availability(
                    page,
                    'available',
                    'exact_retained_detail'
                );
                System.assertEquals(expected.get(key), page.rows.size(), key);
                System.assertEquals(false, page.hasMore);
                for (
                    SecurityObservatoryController.ScanDetailRow row : page.rows
                ) {
                    System.assertEquals(null, row.sourceRecordId);
                    System.assertEquals('AuthSession', row.sourceObjectApiName);
                }
            }
            SecurityObservatoryController.PagedScanDetailResponse first = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'sessions.active_count',
                null,
                null,
                1
            );
            SecurityObservatoryController.PagedScanDetailResponse second = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'sessions.active_count',
                null,
                first.nextCursor,
                2
            );
            System.assertEquals(true, first.hasMore);
            System.assertEquals(2, second.rows.size());
            System.assertEquals(false, second.hasMore);
            System.assertNotEquals(
                first.rows[0].detailId,
                second.rows[0].detailId
            );
            SecurityObservatoryController.PagedScanDetailResponse search = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                scan.Id,
                'sessions.active_count',
                'External',
                null,
                25
            );
            System.assertEquals(1, search.rows.size());
            System.assertEquals('External', search.rows[0].platform);
            System.assertEquals(
                1,
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                        scan.Id,
                        'sessions.low_security_count',
                        'reviewer@example.test',
                        null,
                        25
                    )
                    .rows.size()
            );
            System.assertEquals(
                0,
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                        scan.Id,
                        'sessions.low_security_count',
                        'no match',
                        null,
                        25
                    )
                    .rows.size()
            );
            Test.stopTest();
        }
    }

    @IsTest
    static void boundedSessionEvidenceRemainsAvailableAsLimitedAtEveryDepth() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('s2limit');
        System.runAs(viewer) {
            for (
                String level : new List<String>{
                    'TopIssues',
                    'Balanced',
                    'Everything'
                }
            ) {
                Security_Scan__c scan = createScan(
                    'SESSION-DETAIL-LIMIT-' + level,
                    level
                );
                insertMetric(
                    scan.Id,
                    'sessions.active_count',
                    'Active Sessions',
                    11
                );
                insertMetric(
                    scan.Id,
                    'sessions.unique_user_count',
                    'Users With Active Sessions',
                    2
                );
                insertMetric(
                    scan.Id,
                    'sessions.inactive_user_current_session_count',
                    'Inactive users with current sessions',
                    2
                );
                Database.insert(
                    new List<Security_Scan_Detail__c>{
                        buildSessionEvidence(
                            scan.Id,
                            'Session Event',
                            level + '-event',
                            'API',
                            'LOW',
                            'External',
                            false
                        ),
                        buildSessionEvidence(
                            scan.Id,
                            'User With Active Sessions',
                            level + '-user',
                            null,
                            null,
                            null,
                            false
                        ),
                        buildSessionEvidence(
                            scan.Id,
                            'Inactive User Current Session',
                            level + '-inactive',
                            'API',
                            'LOW',
                            'External',
                            false
                        ),
                        buildSessionFamilyStatus(
                            scan.Id,
                            'observed',
                            'metrics_observed'
                        )
                    },
                    AccessLevel.SYSTEM_MODE
                );
                for (
                    String key : new List<String>{
                        'sessions.active_count',
                        'sessions.unique_user_count',
                        'sessions.inactive_user_current_session_count'
                    }
                ) {
                    SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                        scan.Id,
                        key,
                        null,
                        null,
                        1
                    );
                    assertReq077Availability(
                        page,
                        'retention_depth_limited',
                        'retention_depth_reached_by_design'
                    );
                    System.assertEquals(1, page.rows.size());
                    System.assertEquals(false, page.hasMore);
                    System.assert(
                        page.unavailableReason.contains(
                            key == 'sessions.active_count'
                                ? 'Retained 1 of 11 session events.'
                                : 'Retained 1 of 2 distinct users.'
                        )
                    );
                }
            }
        }
    }

    @IsTest
    static void historicalSessionAggregatesAndUnavailableSourcesNeverInventDetail() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser(
            's2history'
        );
        System.runAs(viewer) {
            Security_Scan__c historical = createScan(
                'SESSION-HISTORICAL',
                'Everything'
            );
            insertMetric(
                historical.Id,
                'sessions.active_count',
                'Active Sessions',
                11
            );
            insertMetric(
                historical.Id,
                'sessions.unique_user_count',
                'Users With Active Sessions',
                1
            );
            insertMetric(
                historical.Id,
                'sessions.api_count',
                'API Sessions',
                0
            );
            Database.insert(
                buildSessionFamilyStatus(
                    historical.Id,
                    'observed',
                    'metrics_observed'
                ),
                AccessLevel.SYSTEM_MODE
            );
            for (
                String key : new List<String>{
                    'sessions.active_count',
                    'sessions.unique_user_count'
                }
            ) {
                SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    historical.Id,
                    key,
                    null,
                    null,
                    25
                );
                assertReq077Availability(
                    page,
                    'not_retained',
                    'no_retained_exact_detail'
                );
                System.assertEquals(0, page.rows.size());
            }
            System.assertEquals(
                0,
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                        historical.Id,
                        'sessions.api_count',
                        null,
                        null,
                        25
                    )
                    .rows.size()
            );
            System.assertEquals(
                'not_assessed',
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                        historical.Id,
                        'sessions.aura_count',
                        null,
                        null,
                        25
                    )
                    .availabilityState
            );
            Security_Scan__c unavailable = createScan(
                'SESSION-SOURCE-UNAVAILABLE',
                'Everything'
            );
            insertMetric(
                unavailable.Id,
                'sessions.active_count',
                'Active Sessions',
                11
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildSessionEvidence(
                        unavailable.Id,
                        'Session Event',
                        'unavailable-event',
                        'API',
                        'LOW',
                        'External',
                        true
                    ),
                    buildSessionFamilyStatus(
                        unavailable.Id,
                        'unavailable',
                        'capacity_truncated'
                    )
                },
                AccessLevel.SYSTEM_MODE
            );
            SecurityObservatoryController.PagedScanDetailResponse unavailablePage = SecurityObservatoryDetailReadService.getMetricDetailsPage(
                unavailable.Id,
                'sessions.active_count',
                null,
                null,
                25
            );
            assertReq077Availability(
                unavailablePage,
                'unavailable',
                'scanner_family_unavailable'
            );
            System.assertEquals(0, unavailablePage.rows.size());
            Security_Scan__c mismatch = createScan(
                'SESSION-COUNT-MISMATCH',
                'Everything'
            );
            insertMetric(
                mismatch.Id,
                'sessions.active_count',
                'Active Sessions',
                1
            );
            Database.insert(
                new List<Security_Scan_Detail__c>{
                    buildSessionEvidence(
                        mismatch.Id,
                        'Session Event',
                        'mismatch-one',
                        'API',
                        'LOW',
                        'External',
                        true
                    ),
                    buildSessionEvidence(
                        mismatch.Id,
                        'Session Event',
                        'mismatch-two',
                        'API',
                        'LOW',
                        'External',
                        true
                    ),
                    buildSessionFamilyStatus(
                        mismatch.Id,
                        'observed',
                        'metrics_observed'
                    )
                },
                AccessLevel.SYSTEM_MODE
            );
            assertReq077Availability(
                SecurityObservatoryDetailReadService.getMetricDetailsPage(
                    mismatch.Id,
                    'sessions.active_count',
                    null,
                    null,
                    25
                ),
                'unavailable',
                'retained_detail_mismatch'
            );
        }
    }

    private static Security_Scan_Detail__c buildSessionEvidence(
        Id scanId,
        String grain,
        String key,
        String sessionType,
        String level,
        String sourceClass,
        Boolean active
    ) {
        String metricKey = grain == 'User With Active Sessions'
            ? 'sessions.unique_user_count'
            : grain == 'Inactive User Current Session'
                  ? 'sessions.inactive_user_current_session_count'
                  : 'sessions.active_count';
        Security_Scan_Detail__c detail = buildVisibilityDetail(
            scanId,
            metricKey,
            grain,
            key,
            active,
            'AuthSession'
        );
        detail.Section__c = 'Sessions';
        detail.SourceRecordId__c = null;
        detail.Application__c = sessionType;
        detail.ApiType__c = level;
        detail.Platform__c = sourceClass;
        return detail;
    }

    private static Security_Scan_Detail__c buildSessionFamilyStatus(
        Id scanId,
        String state,
        String reason
    ) {
        Security_Scan_Detail__c detail = buildScanDetail(
            scanId,
            null,
            'scanner_family.auth_sessions.status',
            'Scanner Family Evidence Status',
            'session-family-' + String.valueOf(scanId)
        );
        detail.Section__c = 'Scanner Status';
        detail.Status__c = state;
        detail.ApiType__c = reason;
        detail.SourceObjectApiName__c = 'ScannerFamily';
        detail.SourceRecordId__c = null;
        detail.UserActive__c = false;
        return detail;
    }

    @IsTest
    static void detailReadsReturnNormalisedEmptyPagesForMissingInputs() {
        Test.startTest();
        SecurityObservatoryController.PagedScanDetailResponse missingMetric = SecurityObservatoryDetailReadService.getMetricDetailsPage(
            null,
            null,
            null,
            null,
            0
        );
        SecurityObservatoryController.PagedScanDetailResponse missingFinding = SecurityObservatoryDetailReadService.getFindingDetailsPage(
            null,
            '',
            null,
            null,
            null
        );
        Test.stopTest();

        System.assertEquals(0, missingMetric.rows.size());
        System.assertEquals(false, missingMetric.hasMore);
        System.assertEquals(25, missingMetric.pageSize);
        System.assertEquals(0, missingMetric.returnedCount);
        System.assertEquals(null, missingMetric.nextCursor);
        System.assertEquals('available', missingMetric.availabilityState);
        System.assertEquals(0, missingFinding.rows.size());
        System.assertEquals(25, missingFinding.pageSize);
    }

    private static Security_Scan__c createScan(String correlationId) {
        return createScan(correlationId, null);
    }

    private static Security_Scan__c createScan(
        String correlationId,
        String effectiveEvidenceLevel
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-1);
        scan.CompletedAt__c = System.now();
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Security scan completed.';
        scan.RetainUntil__c = Date.today().addDays(365);
        scan.EffectiveEvidenceLevel__c = effectiveEvidenceLevel;
        Database.insert(scan, AccessLevel.SYSTEM_MODE);
        return scan;
    }

    private static Security_Scan__c createReq077AvailabilityScan(
        String correlationId,
        String effectiveEvidenceLevel,
        Integer metricCount,
        Integer retainedCount,
        String familyState,
        String familyReason
    ) {
        Security_Scan__c scan = createScan(
            correlationId,
            effectiveEvidenceLevel
        );
        String metricKey = 'identity.mfa_sensitive_permission_count';
        insertMetric(
            scan.Id,
            metricKey,
            'Sensitive identity permission grants',
            metricCount
        );

        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        for (Integer rowIndex = 0; rowIndex < retainedCount; rowIndex++) {
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    metricKey,
                    'Sensitive Identity Permission',
                    correlationId + '-detail-' + String.valueOf(rowIndex),
                    true,
                    'PermissionSet'
                )
            );
        }

        Security_Scan_Detail__c familyStatus = buildScanDetail(
            scan.Id,
            null,
            'scanner_family.identity_policy_drift.status',
            'Scanner Family Evidence Status',
            correlationId + '-family-status'
        );
        familyStatus.Section__c = 'Scanner Status';
        familyStatus.Status__c = familyState;
        familyStatus.ApiType__c = familyReason;
        familyStatus.SubjectUser__c = null;
        familyStatus.SubjectUsername__c = null;
        familyStatus.SubjectName__c = null;
        familyStatus.UserActive__c = false;
        familyStatus.SourceObjectApiName__c = 'ScannerFamily';
        familyStatus.SourceRecordId__c = null;
        familyStatus.SourceRecordName__c = 'Identity Policy Drift';
        details.add(familyStatus);
        Database.insert(details, AccessLevel.SYSTEM_MODE);
        return scan;
    }

    private static Security_Scan__c createRetainedMetricAvailabilityScan(
        String correlationId,
        String effectiveEvidenceLevel,
        String metricKey,
        String metricLabel,
        String detailType,
        Integer metricCount,
        Integer retainedCount,
        String familyKey,
        String familyLabel,
        String familyState,
        String familyReason,
        Boolean includeInactiveRetainedUser
    ) {
        Security_Scan__c scan = createScan(
            correlationId,
            effectiveEvidenceLevel
        );
        insertMetric(scan.Id, metricKey, metricLabel, metricCount);

        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        for (Integer rowIndex = 0; rowIndex < retainedCount; rowIndex++) {
            details.add(
                buildVisibilityDetail(
                    scan.Id,
                    metricKey,
                    detailType,
                    correlationId + '-detail-' + String.valueOf(rowIndex),
                    includeInactiveRetainedUser == true &&
                        rowIndex == 1
                        ? false
                        : true,
                    'User'
                )
            );
        }

        Security_Scan_Detail__c familyStatus = buildScanDetail(
            scan.Id,
            null,
            'scanner_family.' + familyKey + '.status',
            'Scanner Family Evidence Status',
            correlationId + '-family-status'
        );
        familyStatus.Section__c = 'Scanner Status';
        familyStatus.Status__c = familyState;
        familyStatus.ApiType__c = familyReason;
        familyStatus.SubjectUser__c = null;
        familyStatus.SubjectUsername__c = null;
        familyStatus.SubjectName__c = null;
        familyStatus.UserActive__c = false;
        familyStatus.SourceObjectApiName__c = 'ScannerFamily';
        familyStatus.SourceRecordId__c = null;
        familyStatus.SourceRecordName__c = familyLabel;
        details.add(familyStatus);
        Database.insert(details, AccessLevel.SYSTEM_MODE);
        return scan;
    }

    private static SecurityObservatoryController.PagedScanDetailResponse getReq077AvailabilityPage(
        Id scanId
    ) {
        return SecurityObservatoryDetailReadService.getMetricDetailsPage(
            scanId,
            'identity.mfa_sensitive_permission_count',
            null,
            null,
            25
        );
    }

    private static void assertReq077Availability(
        SecurityObservatoryController.PagedScanDetailResponse page,
        String expectedState,
        String expectedReasonCode
    ) {
        System.assertEquals(expectedState, page.availabilityState);
        System.assertEquals(expectedReasonCode, page.availabilityReasonCode);
    }

    private static void insertDirectFamilyStatus(
        Id scanId,
        String familyKey,
        String state,
        String reason
    ) {
        Security_Scan_Detail__c status = buildScanDetail(
            scanId,
            null,
            'scanner_family.' + familyKey + '.status',
            'Scanner Family Evidence Status',
            'direct-family-' + familyKey
        );
        status.Section__c = 'Scanner Status';
        status.Status__c = state;
        status.ApiType__c = reason;
        status.SubjectUser__c = null;
        status.SubjectUsername__c = null;
        status.SubjectName__c = null;
        status.UserActive__c = false;
        status.SourceObjectApiName__c = 'ScannerFamily';
        status.SourceRecordId__c = null;
        status.SourceRecordName__c = familyKey;
        Database.insert(status, AccessLevel.SYSTEM_MODE);
    }

    private static Security_Scan_Detail__c buildVisibilityDetail(
        Id scanId,
        String metricKey,
        String detailType,
        String detailKey,
        Boolean userActive,
        String sourceObjectApiName
    ) {
        Security_Scan_Detail__c detail = buildScanDetail(
            scanId,
            null,
            metricKey,
            detailType,
            detailKey
        );
        detail.Section__c = 'Identity';
        detail.UserActive__c = userActive;
        detail.SourceObjectApiName__c = sourceObjectApiName;
        return detail;
    }

    private static void assertMetricDetailKeys(
        Id scanId,
        String metricKey,
        Set<String> expectedDetailKeys
    ) {
        SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryDetailReadService.getMetricDetailsPage(
            scanId,
            metricKey,
            null,
            null,
            25
        );
        Set<String> actualDetailKeys = new Set<String>();

        for (SecurityObservatoryController.ScanDetailRow row : page.rows) {
            actualDetailKeys.add(row.detailKey);
        }

        System.assertEquals(
            'available',
            page.availabilityState,
            metricKey +
            ' should reconcile using the visible production row population.'
        );
        System.assertEquals(
            expectedDetailKeys,
            actualDetailKeys,
            metricKey +
            ' must return only its exact persistable row classification.'
        );
        System.assertEquals(expectedDetailKeys.size(), page.returnedCount);
        System.assertEquals(false, page.hasMore);
    }

    private static Security_Scan_Detail__c buildScanDetail(
        Id scanId,
        String findingKey,
        String metricKey,
        String detailType,
        String detailKey
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.OBSERVED
        );
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c = detailKey;
        detail.Section__c = 'Permission Sets';
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = findingKey;
        detail.DetailType__c = detailType;
        detail.SubjectUser__c = UserInfo.getUserId();
        detail.SubjectUsername__c = 'reviewer@example.test';
        detail.SubjectName__c = 'Review User';
        detail.UserActive__c = true;
        detail.ProfileName__c = 'Standard User';
        detail.UserType__c = 'Standard';
        detail.SourceObjectApiName__c = 'PermissionSetAssignment';
        detail.SourceRecordId__c = '0Pa_TEST';
        detail.SourceRecordName__c = 'High Risk Permission Set';
        detail.Status__c = 'Assigned';
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Browser__c = 'Not applicable';
        detail.Platform__c = 'Salesforce';
        detail.Application__c = 'Permission Set';
        detail.LoginType__c = 'Not applicable';
        detail.ApiType__c = 'SOQL';
        detail.CountryIso__c = null;
        detail.RiskLevel__c = 'High';
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = 'Sanitised assignment context.';
        detail.Recommendation__c = 'Review the assignment manually.';
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Scan_Detail__c buildLicenceHoldingDetail(
        Id scanId,
        String metricKey,
        String holdingId,
        String holdingName,
        String stableScanSuffix
    ) {
        return buildLicenceHoldingDetail(
            scanId,
            metricKey,
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
            holdingId,
            holdingName,
            stableScanSuffix
        );
    }

    private static Security_Scan_Detail__c buildLicenceHoldingDetail(
        Id scanId,
        String metricKey,
        String family,
        String holdingId,
        String holdingName,
        String stableScanSuffix
    ) {
        Security_Scan_Detail__c detail = buildScanDetail(
            scanId,
            null,
            metricKey,
            family + ' Holding',
            'licence-holding-' + stableScanSuffix + '-' + holdingId
        );
        detail.Section__c = 'Licences';
        detail.SubjectUser__c = null;
        detail.SubjectUsername__c = null;
        detail.SubjectName__c = holdingName;
        detail.UserActive__c = false;
        detail.ProfileName__c = null;
        detail.UserType__c = null;
        detail.SourceObjectApiName__c = SecurityLicenceAssignmentCaptureService.getHoldingSourceObject(
            family
        );
        detail.SourceRecordId__c = holdingId;
        detail.SourceRecordName__c = holdingName;
        detail.Status__c = 'Active';
        detail.Application__c = 'Allowed 10 | Used 1 | Available 9';
        detail.ApiType__c = family;
        detail.RiskLevel__c = 'Info';
        detail.Evidence__c =
            'Sanitised ' +
            family.toLowerCase() +
            ' holding evidence.';
        return detail;
    }

    private static void createAssignmentSummaries(
        Id scanId,
        String family,
        String holdingId,
        String captureStatus,
        Integer capturedCount,
        Decimal expectedCount
    ) {
        String holdingSourceObject = SecurityLicenceAssignmentCaptureService.getHoldingSourceObject(
            family
        );
        List<Security_Scan_Detail__c> summaries = new List<Security_Scan_Detail__c>();

        for (
            String detailType : new List<String>{
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE,
                SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE
            }
        ) {
            Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
            detail.SecurityScan__c = scanId;
            detail.DetailKey__c = EncodingUtil.convertToHex(
                Crypto.generateDigest(
                    'SHA-256',
                    Blob.valueOf(
                        String.valueOf(scanId) +
                            '|' +
                            family +
                            '|' +
                            holdingId +
                            '|' +
                            detailType
                    )
                )
            );
            detail.Section__c = 'Licences';
            detail.MetricKey__c = 'test.assignment.summary';
            detail.DetailType__c = detailType;
            detail.SubjectName__c = 'Assignment holding';
            detail.SourceObjectApiName__c = holdingSourceObject;
            detail.SourceRecordId__c = holdingId;
            detail.SourceRecordName__c = 'Assignment holding';
            detail.Status__c = detailType ==
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
                ? captureStatus
                : null;
            detail.Count__c = detailType ==
                SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
                ? capturedCount
                : expectedCount;
            detail.LastObservedAt__c = System.now();
            detail.ApiType__c = family;
            detail.SensitiveDataRedacted__c = true;
            detail.RetainUntil__c = Date.today().addDays(365);
            summaries.add(detail);
        }

        Database.insert(summaries, AccessLevel.SYSTEM_MODE);
    }

    private static void createLicenceAssignmentRows(
        Id scanId,
        String family,
        String holdingId,
        Integer rowCount
    ) {
        List<Security_Asset_Usage__c> rows = new List<Security_Asset_Usage__c>();
        String assignmentKeyPrefix = EncodingUtil.convertToHex(
                Crypto.generateDigest(
                    'SHA-256',
                    Blob.valueOf(String.valueOf(scanId) + '|' + holdingId)
                )
            )
            .substring(0, 54);

        for (Integer i = 0; i < rowCount; i++) {
            Security_Asset_Usage__c row = new Security_Asset_Usage__c();
            row.AssignmentKey__c =
                assignmentKeyPrefix + String.valueOf(i).leftPad(10, '0');
            row.SecurityScan__c = scanId;
            row.ScanDate__c = Date.today();
            row.User__c = UserInfo.getUserId();
            row.AssigneeDisplayName__c = 'RETAINED_IDENTITY_SECRET_MARKER ' + i;
            row.Username__c = 'identity' + i + '@example.test';
            row.UserActive__c = true;
            row.UsageStatus__c = 'Active';
            row.UsageType__c = family;
            row.LicenceSource__c = family;
            row.LicenceName__c = 'Assignment holding';
            row.SourceObjectApiName__c = SecurityLicenceAssignmentCaptureService.getAssignmentSourceObject(
                family
            );
            row.SourceRecordId__c = holdingId;
            rows.add(row);
        }

        Database.insert(rows, AccessLevel.SYSTEM_MODE);
    }

    private static void assertAssignmentEvidence(
        SecurityObservatoryController.ScanDetailRow row,
        String expectedStatus,
        Decimal expectedCount,
        Integer capturedCount,
        Boolean legacy
    ) {
        System.assertNotEquals(null, row);
        System.assertEquals(expectedStatus, row.assignmentCaptureStatus);
        System.assertEquals(expectedCount, row.assignmentExpectedCount);
        System.assertEquals(capturedCount, row.assignmentCapturedCount);
        System.assertEquals(legacy, row.assignmentLegacy);
    }

    private static void insertMetric(
        Id scanId,
        String metricKey,
        String metricLabel,
        Decimal value
    ) {
        Security_Metric__c metricRecord = new Security_Metric__c();
        metricRecord.SecurityScan__c = scanId;
        metricRecord.ScanDate__c = Date.today();
        metricRecord.Section__c = 'Logins';
        metricRecord.MetricKey__c = metricKey;
        metricRecord.MetricLabel__c = metricLabel;
        metricRecord.MetricType__c = 'Count';
        metricRecord.NumberValue__c = value;
        metricRecord.Severity__c = 'Info';
        metricRecord.DisplayOrder__c = 10;
        metricRecord.Evidence__c = 'Sanitised login metric evidence.';
        metricRecord.Recommendation__c = 'Review login posture manually.';
        Database.insert(metricRecord, AccessLevel.SYSTEM_MODE);
    }

    private static Security_Asset__c createAsset() {
        return createAsset(
            'Test Connected App',
            'ConnectedApplication:0SO_TEST'
        );
    }

    private static Security_Asset__c createAsset(
        String assetName,
        String assetKey
    ) {
        Security_Asset__c assetRecord = new Security_Asset__c();
        assetRecord.Name = assetName;
        assetRecord.AssetKey__c = assetKey;
        assetRecord.AssetType__c = 'Connected App';
        assetRecord.AssetStatus__c = 'Active';
        assetRecord.RiskLevel__c = 'Medium';
        assetRecord.PubliclyExposed__c = false;
        assetRecord.AuthenticationType__c = 'OAuth 2.0';
        assetRecord.ExternalSystem__c = 'Salesforce';
        assetRecord.FirstSeenAt__c = System.now().addDays(-10);
        assetRecord.LastSeenAt__c = System.now().addDays(-1);
        assetRecord.LastChangedAt__c = System.now();
        assetRecord.CurrentSnapshotHash__c = 'detail-read-asset';
        Database.insert(assetRecord, AccessLevel.SYSTEM_MODE);
        return assetRecord;
    }

    private static void createAssetSource(Id assetId, String sourceRecordName) {
        Security_Asset_Source__c sourceRecord = new Security_Asset_Source__c();
        sourceRecord.SecurityAsset__c = assetId;
        sourceRecord.AssetSourceKey__c =
            UserInfo.getOrganizationId() + '|ConnectedApplication|0SO_TEST';
        sourceRecord.SourceOrgId__c = UserInfo.getOrganizationId();
        sourceRecord.SourceOrgName__c = 'Test Org';
        sourceRecord.SourceOrgType__c = 'Sandbox';
        sourceRecord.SourceType__c = 'Connected App';
        sourceRecord.SourceObjectApiName__c = 'ConnectedApplication';
        sourceRecord.SourceRecordId__c = '0SO_TEST';
        sourceRecord.SourceRecordName__c = sourceRecordName;
        sourceRecord.SourceStatus__c = 'Active';
        sourceRecord.FirstSeenAt__c = System.now();
        sourceRecord.LastSeenAt__c = System.now();
        sourceRecord.LastChangedAt__c = System.now();
        sourceRecord.SnapshotHash__c = 'detail-read-source';
        sourceRecord.Evidence__c = 'Sanitised connected app evidence.';
        sourceRecord.RetainUntil__c = Date.today().addDays(365);
        Database.insert(sourceRecord, AccessLevel.SYSTEM_MODE);
    }

    private static void createAssetUsage(
        Id scanId,
        Id assetId,
        String username,
        Boolean userActive,
        String usageStatus,
        String licenceName,
        String evidence
    ) {
        Security_Asset_Usage__c usageRecord = new Security_Asset_Usage__c();
        usageRecord.SecurityScan__c = scanId;
        usageRecord.SecurityAsset__c = assetId;
        usageRecord.ScanDate__c = Date.today();
        usageRecord.User__c = UserInfo.getUserId();
        usageRecord.Username__c = username;
        usageRecord.UserActive__c = userActive;
        usageRecord.UserFrozen__c = false;
        usageRecord.UsageType__c = 'OAuth Token';
        usageRecord.UsageStatus__c = usageStatus;
        usageRecord.LicenceSource__c = 'None';
        usageRecord.LicenceName__c = licenceName;
        usageRecord.SourceObjectApiName__c = 'OAuthToken';
        usageRecord.LastUsedAt__c = System.now();
        usageRecord.UseCount__c = 5;
        usageRecord.ExpectedForRole__c = false;
        usageRecord.AccessMismatch__c = false;
        usageRecord.RiskLevel__c = 'Medium';
        usageRecord.Evidence__c = evidence;
        Database.insert(usageRecord, AccessLevel.SYSTEM_MODE);
    }
}
