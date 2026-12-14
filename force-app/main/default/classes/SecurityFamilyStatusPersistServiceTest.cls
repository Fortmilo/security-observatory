@IsTest
private class SecurityFamilyStatusPersistServiceTest {
    @IsTest
    static void sourceVisibilityQualifiesWithoutReplacingObservedOrZeroState() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );
        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ080-SOURCE-LIMIT',
                0,
                0,
                'Source population completeness test.'
            );
            insertMetric(scan.Id, 'oauth.active_token_count', 3);
            insertMetric(scan.Id, 'users.total_count', 0);
            insertMetric(scan.Id, 'logins.failed_count', 0);
            insertMetric(scan.Id, 'connected_apps.total_count', 0);
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{
                    'oauth_tokens',
                    'user_security',
                    'login_history',
                    'connected_apps'
                },
                new List<String>(),
                null,
                new Map<String, String>(),
                new Map<String, String>{
                    'oauth_tokens' => 'source_visibility_limited',
                    'user_security' => 'source_visibility_limited',
                    'login_history' => 'source_visibility_limited'
                }
            );
            Map<String, Security_Scan_Detail__c> rows = statusRowsByFamily(scan.Id);
            assertFamilyState(
                scan.Id,
                rows.get('oauth_tokens'),
                'oauth_tokens',
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                1
            );
            assertFamilyState(
                scan.Id,
                rows.get('user_security'),
                'user_security',
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                1
            );
            assertFamilyState(
                scan.Id,
                rows.get('login_history'),
                'login_history',
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                1
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                rows.get('connected_apps').Status__c,
                'An unrelated family retains its ordinary state.'
            );
            System.assertEquals('zero_metrics_observed', rows.get('connected_apps').ApiType__c);
            System.assertEquals(3, metricValue(scan.Id, 'oauth.active_token_count'));
            System.assertEquals(0, metricValue(scan.Id, 'users.total_count'));
            System.assertEquals(0, metricValue(scan.Id, 'logins.failed_count'));

            Security_Scan__c cappedScan = createCompletedScan(
                'REQ080-SOURCE-CAP',
                0,
                0,
                'Capacity truncation test.'
            );
            insertMetric(cappedScan.Id, 'oauth.active_token_count', 0);
            SecurityFamilyStatusPersistService.persistForScan(
                cappedScan.Id,
                new List<String>{ 'oauth_tokens' },
                new List<String>(),
                null,
                new Map<String, String>{
                    'oauth_tokens' => SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE
                },
                new Map<String, String>{ 'oauth_tokens' => 'capacity_truncated' }
            );
            Security_Scan_Detail__c cappedStatus = statusRowsByFamily(cappedScan.Id)
                .get('oauth_tokens');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                cappedStatus.Status__c
            );
            System.assertEquals('capacity_truncated', cappedStatus.ApiType__c);
            System.assertEquals(null, cappedStatus.Count__c);

            Security_Scan__c failedScan = createCompletedScan(
                'REQ080-SOURCE-ERROR',
                1,
                0,
                'Scanner error precedence test.'
            );
            insertMetric(failedScan.Id, 'oauth.active_token_count', 0);
            SecurityFamilyStatusPersistService.persistForScan(
                failedScan.Id,
                new List<String>{ 'oauth_tokens' },
                new List<String>{ 'oauth_tokens' },
                new Map<String, String>{ 'oauth_tokens' => 'source_query_failed' },
                new Map<String, String>{
                    'oauth_tokens' => SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE
                },
                new Map<String, String>{ 'oauth_tokens' => 'capacity_truncated' }
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                statusRowsByFamily(failedScan.Id).get('oauth_tokens').Status__c,
                'Scanner failure must outrank capacity limitation.'
            );
        }
    }

    @IsTest
    static void identityCapacityReasonsPersistUnavailableWithoutChangingNormalMetrics() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser('famop');
        System.runAs(operatorUser) {
            List<String> families = new List<String>{
                'auth_sessions',
                'identity_policy_drift'
            };
            Security_Scan__c cappedScan = createCompletedScan(
                'REQ083-FAMILY-CAP', 0, 0, 'Identity source capacity test.'
            );
            SecurityFamilyStatusPersistService.persistForScan(
                cappedScan.Id,
                families,
                new List<String>(),
                null,
                new Map<String, String>{
                    'auth_sessions' => SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                    'identity_policy_drift' => SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE
                },
                new Map<String, String>{
                    'auth_sessions' => 'capacity_truncated',
                    'identity_policy_drift' => 'capacity_truncated'
                }
            );
            Map<String, Security_Scan_Detail__c> cappedRows = statusRowsByFamily(cappedScan.Id);
            for (String familyKey : families) {
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                    cappedRows.get(familyKey).Status__c
                );
                System.assertEquals('capacity_truncated', cappedRows.get(familyKey).ApiType__c);
                System.assertEquals(null, cappedRows.get(familyKey).Count__c);
            }

            Security_Scan__c normalScan = createCompletedScan(
                'REQ083-FAMILY-NORMAL', 0, 0, 'Identity ordinary evidence test.'
            );
            insertMetric(normalScan.Id, 'sessions.active_count', 0);
            insertMetric(normalScan.Id, 'identity.policy_checked_count', 1);
            SecurityFamilyStatusPersistService.persistForScan(
                normalScan.Id,
                families,
                new List<String>()
            );
            Map<String, Security_Scan_Detail__c> normalRows = statusRowsByFamily(normalScan.Id);
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                normalRows.get('auth_sessions').Status__c
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                normalRows.get('identity_policy_drift').Status__c
            );
        }
    }

    @IsTest
    static void setupAuditCapacityPreservesObservedStateAndReasonForConsumers() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );
        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ085-SETUP-AUDIT-CAP',
                0,
                0,
                'Setup Audit bounded evidence test.'
            );
            List<String> metricKeys = new List<String>{
                'setup_audit.changes_7_days_count',
                'setup_audit.changes_30_days_count',
                'setup_audit.changes_90_days_count',
                'setup_audit.sensitive_changes_7_days_count',
                'setup_audit.sensitive_changes_30_days_count',
                'setup_audit.sensitive_changes_90_days_count',
                'setup_audit.admin_or_delegated_admin_changes_count'
            };
            for (String metricKey : metricKeys) {
                insertMetric(scan.Id, metricKey, 0);
            }
            insertCoverageDetail(
                scan,
                'setup_audit.coverage_check',
                'Source Coverage Check',
                'capacity_truncated',
                'setup-audit-capacity'
            );

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'setup_audit' },
                new List<String>(),
                null,
                new Map<String, String>(),
                new Map<String, String>{
                    'setup_audit' => 'capacity_truncated'
                }
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('setup_audit');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                statusRow.Status__c,
                'A successful bounded query must preserve observed state rather than become Unavailable.'
            );
            System.assertEquals('capacity_truncated', statusRow.ApiType__c);
            System.assertEquals(metricKeys.size(), statusRow.Count__c);
            System.assertEquals('Warning', statusRow.RiskLevel__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'setup_audit'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                familyStatus.evidenceState
            );
            System.assertEquals('capacity_truncated', familyStatus.safeReasonCode);
            System.assertEquals(7, familyStatus.zeroObservedMetricCount);
            for (
                SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metricStatus : familyStatus.metricStatuses
            ) {
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                    metricStatus.evidenceState
                );
                System.assertEquals(
                    'capacity_truncated',
                    metricStatus.safeReasonCode,
                    'Consumers receive the bound reason alongside every observed zero.'
                );
            }
            for (String metricKey : metricKeys) {
                System.assertEquals(0, metricValue(scan.Id, metricKey));
            }
        }
    }

    private static void assertFamilyState(
        Id scanId,
        Security_Scan_Detail__c statusRow,
        String familyKey,
        String expectedState,
        Integer expectedCount
    ) {
        System.assertEquals(expectedState, statusRow.Status__c);
        System.assertEquals('source_visibility_limited', statusRow.ApiType__c);
        System.assertEquals(expectedCount, statusRow.Count__c);
        System.assertEquals('Info', statusRow.RiskLevel__c);
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = getFamilyStatus(
            scanId,
            familyKey
        );
        System.assertEquals(expectedState, status.evidenceState);
        System.assertEquals(expectedState, status.metricStatuses[0].evidenceState);
        System.assertEquals(
            'source_visibility_limited',
            status.safeReasonCode
        );
    }

    @IsTest
    static void topIssuesObservedFamilyUsesRetentionDepthReason() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ075-TOP-ISSUES-STATUS',
                0,
                0,
                'REQ-075 bounded retention status test.'
            );
            scan.EffectiveEvidenceLevel__c = 'TopIssues';
            SecurityObservatoryTestAccess.updateRecord(scan);
            insertMetric(scan.Id, 'connected_apps.total_count', 3);

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'connected_apps' },
                new List<String>()
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('connected_apps');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                statusRow.Status__c
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
                statusRow.ApiType__c
            );
            System.assertEquals(1, statusRow.Count__c);
        }
    }

    @IsTest
    static void queueableCompletionPersistsObservedAndSkippedRows() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            resetQueueableTestState();
            ConnectedAppScanner.testAssetRecords = new List<SecurityScanResult.AssetRecord>{
                buildConnectedAppAsset(
                    'ConnectedApplication:REQ039R001',
                    'REQ-039R Demo App',
                    'REQ039R001'
                )
            };

            Security_Scan__c scan = createQueuedScan('REQ039R-STATUS-QUEUE');

            runQueueablePlanDirect(
                scan.Id,
                new List<String>{ SecurityScanQueueable.SCANNER_CONNECTED_APPS }
            );

            Map<String, Security_Scan_Detail__c> rowsByFamily = statusRowsByFamily(
                scan.Id
            );
            System.assertEquals(catalogueSize(), rowsByFamily.size());

            Security_Scan_Detail__c connectedApps = rowsByFamily.get(
                'connected_apps'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                connectedApps.Status__c
            );
            assertStatusRowShape(
                connectedApps,
                scan,
                'connected_apps',
                'metrics_observed'
            );
            System.assertEquals(1, connectedApps.Count__c);
            System.assertEquals('Info', connectedApps.RiskLevel__c);

            Security_Scan_Detail__c oauthTokens = rowsByFamily.get(
                'oauth_tokens'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
                oauthTokens.Status__c
            );
            assertStatusRowShape(
                oauthTokens,
                scan,
                'oauth_tokens',
                'selected_scan_omitted'
            );

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus connectedStatus = getFamilyStatus(
                scan.Id,
                'connected_apps'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                connectedStatus.evidenceState
            );
            System.assertEquals(
                'metrics_observed',
                connectedStatus.safeReasonCode
            );

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus skippedStatus = getFamilyStatus(
                scan.Id,
                'oauth_tokens'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
                skippedStatus.evidenceState
            );
            System.assertEquals(
                'selected_scan_omitted',
                skippedStatus.safeReasonCode
            );

            resetQueueableTestState();
        }
    }

    @IsTest
    static void emptyPlanCompletesAndCalloutFirstPlanChainsSafely() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            resetQueueableTestState();

            Security_Scan__c emptyPlanScan = createQueuedScan(
                'REQ039R-STATUS-EMPTY-PLAN'
            );
            runQueueablePlanDirect(emptyPlanScan.Id, new List<String>());

            Security_Scan__c completedScan = [
                SELECT ScanStatus__c, ErrorCount__c
                FROM Security_Scan__c
                WHERE Id = :emptyPlanScan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Completed', completedScan.ScanStatus__c);
            System.assertEquals(0, completedScan.ErrorCount__c);

            Map<String, Security_Scan_Detail__c> rowsByFamily = statusRowsByFamily(
                emptyPlanScan.Id
            );
            System.assertEquals(catalogueSize(), rowsByFamily.size());

            Security_Scan_Detail__c connectedApps = rowsByFamily.get(
                'connected_apps'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
                connectedApps.Status__c
            );
            assertStatusRowShape(
                connectedApps,
                emptyPlanScan,
                'connected_apps',
                'unknown_state'
            );
            System.assertEquals(null, connectedApps.Count__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                emptyPlanScan.Id,
                'connected_apps'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
                familyStatus.evidenceState
            );
            System.assertEquals('unknown_state', familyStatus.safeReasonCode);

            Security_Scan__c calloutFirstScan = createQueuedScan(
                'REQ039R-STATUS-CALLOUT-FIRST'
            );
            SecurityScanQueueable.lastEnqueuedJobForTest = null;
            SecurityScanQueueable queueable = new SecurityScanQueueable(
                calloutFirstScan.Id,
                new List<String>{ SecurityScanQueueable.SCANNER_OAUTH_TOKENS }
            );
            queueable.execute(null);

            System.assertNotEquals(
                null,
                SecurityScanQueueable.lastEnqueuedJobForTest
            );
            System.assertEquals(
                0,
                SecurityScanQueueable.lastEnqueuedJobForTest.scannerIndex
            );

            Security_Scan__c runningScan = [
                SELECT ScanStatus__c
                FROM Security_Scan__c
                WHERE Id = :calloutFirstScan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals('Running', runningScan.ScanStatus__c);
            System.assertEquals(
                0,
                statusRowsByFamily(calloutFirstScan.Id).size()
            );

            Security_Scan__c nullPlanScan = createQueuedScan(
                'REQ039R-STATUS-NULL-PLAN'
            );
            SecurityScanQueueable.lastEnqueuedJobForTest = null;
            new SecurityScanQueueable(nullPlanScan.Id, null).execute(null);

            Security_Scan__c nullPlanCompletedScan = [
                SELECT ScanStatus__c, ErrorCount__c
                FROM Security_Scan__c
                WHERE Id = :nullPlanScan.Id
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Completed',
                nullPlanCompletedScan.ScanStatus__c
            );
            System.assertEquals(0, nullPlanCompletedScan.ErrorCount__c);
            System.assertEquals(
                catalogueSize(),
                statusRowsByFamily(nullPlanScan.Id).size()
            );
            System.assertEquals(
                null,
                SecurityScanQueueable.lastEnqueuedJobForTest
            );

            resetQueueableTestState();
        }
    }

    @IsTest
    static void selectedFamilyWithoutOutputPersistsNotReturned() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ039R-STATUS-NOT-RETURNED',
                0,
                0,
                'REQ-039R safe test scan.'
            );

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'connected_apps' },
                new List<String>()
            );

            Map<String, Security_Scan_Detail__c> rowsByFamily = statusRowsByFamily(
                scan.Id
            );
            Security_Scan_Detail__c connectedApps = rowsByFamily.get(
                'connected_apps'
            );

            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED,
                connectedApps.Status__c
            );
            System.assertEquals('no_family_output', connectedApps.ApiType__c);
            System.assertEquals(0, connectedApps.Count__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'connected_apps'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED,
                familyStatus.evidenceState
            );
            System.assertEquals(
                true,
                familyStatus.missingMetricKeys.contains(
                    'connected_apps.total_count'
                )
            );
        }
    }

    @IsTest
    static void zeroMetricPersistsZeroObservedInsteadOfNotReturned() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ039R-STATUS-ZERO',
                0,
                0,
                'REQ-039R safe zero test scan.'
            );
            insertMetric(scan.Id, 'connected_apps.total_count', 0);

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'connected_apps' },
                new List<String>()
            );

            Security_Scan_Detail__c connectedApps = statusRowsByFamily(scan.Id)
                .get('connected_apps');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                connectedApps.Status__c
            );
            System.assertEquals(
                'zero_metrics_observed',
                connectedApps.ApiType__c
            );
            System.assertEquals(1, connectedApps.Count__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'connected_apps'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                familyStatus.evidenceState
            );
            System.assertEquals(
                false,
                familyStatus.missingMetricKeys.contains(
                    'connected_apps.total_count'
                )
            );
        }
    }

    @IsTest
    static void unsupportedDelegatedAdminWithoutMetricsIsSkipped() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'DELEGATED-UNSUPPORTED',
                0,
                0,
                'Delegated Admin unsupported-source status test.'
            );
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'delegated_admin' },
                new List<String>()
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('delegated_admin');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
                statusRow.Status__c
            );
            System.assertEquals('source_not_exposed', statusRow.ApiType__c);
            System.assertEquals(0, statusRow.Count__c);
            System.assertEquals('Info', statusRow.RiskLevel__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'delegated_admin'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
                familyStatus.evidenceState
            );
            System.assertEquals(false, familyStatus.expectedForScan);
            System.assertEquals(0, familyStatus.scannerErrorCount);
        }
    }

    @IsTest
    static void delegatedAdminSuccessfulEmptyMetricsPersistAsZeroObserved() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'DELEGATED-ZERO-OBSERVED',
                0,
                0,
                'Delegated Admin successful-empty status test.'
            );
            for (
                String metricKey : new List<String>{
                    'delegated_admin.group_count',
                    'delegated_admin.active_member_count',
                    'delegated_admin.grant_count',
                    'delegated_admin.risk_count'
                }
            ) {
                insertMetric(scan.Id, metricKey, 0);
            }

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'delegated_admin' },
                new List<String>()
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('delegated_admin');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                statusRow.Status__c
            );
            System.assertEquals('zero_metrics_observed', statusRow.ApiType__c);
            System.assertEquals(4, statusRow.Count__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'delegated_admin'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                familyStatus.evidenceState
            );
            System.assertEquals(4, familyStatus.zeroObservedMetricCount);
        }
    }

    @IsTest
    static void connectedAppCoverageOutranksStrayZeroMetric() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'ISSUE68-CONNECTED-COVERAGE',
                0,
                1,
                'Safe Connected App required-coverage test scan.'
            );
            insertMetric(scan.Id, 'connected_apps.total_count', 0);
            insertCoverageDetail(
                scan,
                'connected_apps.source_coverage_gap',
                'Source Coverage Check',
                'source_query_unavailable',
                'connected-app'
            );

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'connected_apps' },
                new List<String>()
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('connected_apps');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                statusRow.Status__c
            );
            System.assertEquals(
                'source_query_unavailable',
                statusRow.ApiType__c
            );
            System.assertEquals(1, statusRow.Count__c);
            System.assertEquals('Warning', statusRow.RiskLevel__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'connected_apps'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                familyStatus.evidenceState
            );
            System.assertEquals(
                'source_query_unavailable',
                familyStatus.safeReasonCode
            );
            System.assertEquals(1, familyStatus.zeroObservedMetricCount);
            System.assert(
                familyStatus.coverageKeys.contains(
                    'connected_apps.source_coverage_gap'
                )
            );
        }
    }

    @IsTest
    static void siteCoverageGapsOutrankPartialAndAllNullMetricEvidence() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c partialScan = createCompletedScan(
                'ISSUE69-SITE-PARTIAL',
                0,
                1,
                'Safe Site partial-source test scan.'
            );
            insertMetric(partialScan.Id, 'experiencecloud.network_count', 1);
            insertCoverageDetail(
                partialScan,
                'site.source_coverage_gap',
                'Source Coverage Check',
                'source_visibility_limited',
                'site-partial'
            );

            SecurityFamilyStatusPersistService.persistForScan(
                partialScan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );

            Security_Scan_Detail__c partialStatus = statusRowsByFamily(
                    partialScan.Id
                )
                .get('site_exposure');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                partialStatus.Status__c
            );
            System.assertEquals(
                'source_visibility_limited',
                partialStatus.ApiType__c
            );
            System.assertEquals(1, partialStatus.Count__c);

            Security_Scan__c totalFailureScan = createCompletedScan(
                'ISSUE69-SITE-TOTAL-FAILURE',
                0,
                2,
                'Safe Site all-source failure test scan.'
            );
            for (
                SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
            ) {
                if (entry.familyKey == 'site_exposure') {
                    for (String metricKey : entry.expectedMetricKeys) {
                        insertMetric(totalFailureScan.Id, metricKey, null);
                    }
                }
            }
            insertCoverageDetail(
                totalFailureScan,
                'site.source_coverage_gap',
                'Source Coverage Check',
                'source_query_unavailable',
                'site-total'
            );
            insertCoverageDetail(
                totalFailureScan,
                'experiencecloud.source_coverage_gap',
                'Source Coverage Check',
                'source_query_failed',
                'network-total'
            );

            SecurityFamilyStatusPersistService.persistForScan(
                totalFailureScan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );

            Security_Scan_Detail__c totalFailureStatus = statusRowsByFamily(
                    totalFailureScan.Id
                )
                .get('site_exposure');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                totalFailureStatus.Status__c
            );
            System.assertEquals(
                'coverage_limited',
                totalFailureStatus.ApiType__c
            );
            System.assertEquals(2, totalFailureStatus.Count__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamilyStatus(
                totalFailureScan.Id,
                'site_exposure'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                family.evidenceState
            );
            System.assertEquals(0, family.observedMetricCount);
            System.assertEquals(0, family.zeroObservedMetricCount);
            System.assertNotEquals(
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                family.evidenceState
            );
        }
    }

    @IsTest
    static void networkSourceNotExposedIsUnsupportedUnlessARequiredSourceFails() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c caveatScan = createCompletedScan(
                'ISSUE-NETWORK-NOT-EXPOSED',
                0,
                0,
                'Safe Network source-not-exposed test scan.'
            );
            for (
                String metricKey : new List<String>{
                    'site.total_count',
                    'site.active_count',
                    'site.inactive_count',
                    'site.public_exposure_count'
                }
            ) {
                insertMetric(caveatScan.Id, metricKey, 0);
            }
            insertMetric(caveatScan.Id, 'experiencecloud.network_count', null);
            insertMetric(
                caveatScan.Id,
                'experiencecloud.active_network_count',
                null
            );
            insertCoverageDetailWithStatus(
                caveatScan,
                'experiencecloud.source_coverage_gap',
                'Source Coverage Check',
                'source_not_exposed',
                'network-not-exposed',
                'unsupported',
                'Info'
            );

            SecurityFamilyStatusPersistService.persistForScan(
                caveatScan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );

            Security_Scan_Detail__c caveatStatus = statusRowsByFamily(
                    caveatScan.Id
                )
                .get('site_exposure');
            System.assertEquals('unsupported', caveatStatus.Status__c);
            System.assertEquals('source_not_exposed', caveatStatus.ApiType__c);
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus caveatFamily = getFamilyStatus(
                caveatScan.Id,
                'site_exposure'
            );
            System.assertEquals('unsupported', caveatFamily.evidenceState);
            System.assertEquals(
                'source_not_exposed',
                caveatFamily.safeReasonCode
            );
            System.assertEquals(4, caveatFamily.zeroObservedMetricCount);

            Security_Scan__c mixedScan = createCompletedScan(
                'ISSUE-NETWORK-CAVEAT-SITE-FAILURE',
                0,
                1,
                'Safe mixed required-source test scan.'
            );
            insertCoverageDetailWithStatus(
                mixedScan,
                'experiencecloud.source_coverage_gap',
                'Source Coverage Check',
                'source_not_exposed',
                'network-not-exposed-mixed',
                'unsupported',
                'Info'
            );
            insertCoverageDetail(
                mixedScan,
                'site.source_coverage_gap',
                'Source Coverage Check',
                'source_query_failed',
                'site-failed-mixed'
            );

            SecurityFamilyStatusPersistService.persistForScan(
                mixedScan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );

            Security_Scan_Detail__c mixedStatus = statusRowsByFamily(
                    mixedScan.Id
                )
                .get('site_exposure');
            System.assertEquals('unavailable', mixedStatus.Status__c);
            System.assertEquals('source_query_failed', mixedStatus.ApiType__c);
        }
    }

    @IsTest
    static void coverageGapOutranksSuccessfulPermissionRiskMetric() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ066-PARTIAL-PERMISSION-RISK',
                0,
                1,
                'REQ-066 safe partial-source test scan.'
            );
            insertMetric(
                scan.Id,
                'permission_risk.high_risk_profile_grant_count',
                1
            );

            Security_Scan_Detail__c coverageDetail = new Security_Scan_Detail__c();
            SecurityEvidenceType.setDetailType(
                coverageDetail,
                SecurityEvidenceType.INFERRED
            );
            coverageDetail.SecurityScan__c = scan.Id;
            coverageDetail.DetailKey__c =
                'req066-permission-set-coverage-' + String.valueOf(scan.Id);
            coverageDetail.Section__c = 'Permission Sets';
            coverageDetail.MetricKey__c = 'permission_risk.permission_set_source_coverage_gap';
            coverageDetail.DetailType__c = 'Permission Set Source Coverage Gap';
            coverageDetail.Status__c = 'Review required';
            coverageDetail.ApiType__c = 'permission_fields_not_discoverable';
            coverageDetail.Count__c = 1;
            coverageDetail.RiskLevel__c = 'Medium';
            coverageDetail.Evidence__c = 'Safe partial source evidence.';
            coverageDetail.Recommendation__c = 'Review source prerequisites manually.';
            coverageDetail.SensitiveDataRedacted__c = true;
            coverageDetail.RetainUntil__c = scan.RetainUntil__c;
            SecurityObservatoryTestAccess.insertRecord(coverageDetail);

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'permission_risk' },
                new List<String>()
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('permission_risk');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                statusRow.Status__c
            );
            System.assertEquals(
                'permission_fields_not_discoverable',
                statusRow.ApiType__c
            );
            System.assertEquals(1, statusRow.Count__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'permission_risk'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                familyStatus.evidenceState
            );
            System.assertEquals(1, familyStatus.observedMetricCount);
            System.assert(
                familyStatus.coverageKeys.contains(
                    'permission_risk.permission_set_source_coverage_gap'
                )
            );
        }
    }

    @IsTest
    static void profileGapOutranksSuccessfulPermissionSetMetric() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ066-PARTIAL-PROFILE',
                0,
                1,
                'REQ-066 safe inverse partial-source test scan.'
            );
            insertMetric(
                scan.Id,
                'permission_risk.high_risk_permission_set_count',
                1
            );

            Security_Scan_Detail__c coverageDetail = new Security_Scan_Detail__c();
            SecurityEvidenceType.setDetailType(
                coverageDetail,
                SecurityEvidenceType.INFERRED
            );
            coverageDetail.SecurityScan__c = scan.Id;
            coverageDetail.DetailKey__c =
                'req066-profile-coverage-' + String.valueOf(scan.Id);
            coverageDetail.Section__c = 'Permission Sets';
            coverageDetail.MetricKey__c = 'permission_risk.profile_source_coverage_gap';
            coverageDetail.DetailType__c = 'Profile Source Coverage Gap';
            coverageDetail.Status__c = 'Review required';
            coverageDetail.ApiType__c = 'source_query_unavailable';
            coverageDetail.Count__c = 1;
            coverageDetail.RiskLevel__c = 'Medium';
            coverageDetail.Evidence__c = 'Safe inverse partial source evidence.';
            coverageDetail.Recommendation__c = 'Review source prerequisites manually.';
            coverageDetail.SensitiveDataRedacted__c = true;
            coverageDetail.RetainUntil__c = scan.RetainUntil__c;
            SecurityObservatoryTestAccess.insertRecord(coverageDetail);

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'permission_risk' },
                new List<String>()
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('permission_risk');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                statusRow.Status__c
            );
            System.assertEquals(
                'source_query_unavailable',
                statusRow.ApiType__c
            );
            System.assertEquals(1, statusRow.Count__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'permission_risk'
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                familyStatus.evidenceState
            );
            System.assertEquals(1, familyStatus.observedMetricCount);
            System.assert(
                familyStatus.coverageKeys.contains(
                    'permission_risk.profile_source_coverage_gap'
                )
            );
        }
    }

    @IsTest
    static void bothRequiredPermissionRiskGapsPersistOneDegradedFamilyState() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ066-BOTH-REQUIRED-SOURCES',
                0,
                2,
                'REQ-066 safe dual required-source test scan.'
            );
            insertMetric(
                scan.Id,
                'permission_risk.high_risk_permission_set_assignment_count',
                2
            );
            insertCoverageDetail(
                scan,
                'permission_risk.permission_set_source_coverage_gap',
                'Permission Set Source Coverage Gap',
                'permission_fields_not_discoverable',
                'permission-set'
            );
            insertCoverageDetail(
                scan,
                'permission_risk.profile_source_coverage_gap',
                'Profile Source Coverage Gap',
                'source_query_unavailable',
                'profile'
            );

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'permission_risk' },
                new List<String>()
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('permission_risk');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                statusRow.Status__c
            );
            System.assertEquals('coverage_limited', statusRow.ApiType__c);
            System.assertEquals(2, statusRow.Count__c);

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                scan.Id,
                'permission_risk'
            );
            System.assert(
                familyStatus.coverageKeys.contains(
                    'permission_risk.permission_set_source_coverage_gap'
                )
            );
            System.assert(
                familyStatus.coverageKeys.contains(
                    'permission_risk.profile_source_coverage_gap'
                )
            );
        }
    }

    @IsTest
    static void optionalPermissionSetGroupLimitationDoesNotDegradeRequiredSources() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            String optionalFindingKey = 'permission_risk.permission_set_group_source_visibility_limited';
            Security_Scan__c optionalOnlyScan = createCompletedScan(
                'REQ066-OPTIONAL-PSG-ONLY',
                0,
                1,
                'REQ-066 safe optional-source-only test scan.'
            );
            insertCoverageFinding(optionalOnlyScan, optionalFindingKey);

            SecurityFamilyStatusPersistService.persistForScan(
                optionalOnlyScan.Id,
                new List<String>{ 'permission_risk' },
                new List<String>()
            );

            Security_Scan_Detail__c optionalOnlyStatus = statusRowsByFamily(
                    optionalOnlyScan.Id
                )
                .get('permission_risk');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_NOT_RETURNED,
                optionalOnlyStatus.Status__c
            );
            System.assertEquals(
                'no_family_output',
                optionalOnlyStatus.ApiType__c
            );
            System.assertNotEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                optionalOnlyStatus.Status__c
            );
            System.assert(
                getFamilyStatus(optionalOnlyScan.Id, 'permission_risk')
                    .coverageKeys.contains(optionalFindingKey)
            );

            Security_Scan__c retainedOptionalScan = createCompletedScan(
                'REQ066-OPTIONAL-PSG-RETAINED',
                0,
                1,
                'REQ-066 safe retained optional-source test scan.'
            );
            insertMetric(
                retainedOptionalScan.Id,
                'permission_risk.permission_set_group_visibility_gap_count',
                1
            );
            insertCoverageFinding(retainedOptionalScan, optionalFindingKey);

            SecurityFamilyStatusPersistService.persistForScan(
                retainedOptionalScan.Id,
                new List<String>{ 'permission_risk' },
                new List<String>()
            );

            Security_Scan_Detail__c retainedOptionalStatus = statusRowsByFamily(
                    retainedOptionalScan.Id
                )
                .get('permission_risk');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                retainedOptionalStatus.Status__c
            );
            System.assertEquals(
                'metrics_observed',
                retainedOptionalStatus.ApiType__c
            );

            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus retainedFamilyStatus = getFamilyStatus(
                retainedOptionalScan.Id,
                'permission_risk'
            );
            System.assert(
                retainedFamilyStatus.returnedMetricKeys.contains(
                    'permission_risk.permission_set_group_visibility_gap_count'
                )
            );
            System.assert(
                retainedFamilyStatus.coverageKeys.contains(optionalFindingKey)
            );
        }
    }

    @IsTest
    static void nonPermissionFamilyObservedPrecedenceRemainsUnchanged() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            Security_Scan__c scan = createCompletedScan(
                'REQ066-NO-SHARED-PRECEDENCE',
                0,
                1,
                'REQ-066 shared-service blast-radius guard.'
            );
            insertMetric(
                scan.Id,
                'data_exfiltration.high_risk_permission_users_count',
                1
            );

            Security_Scan_Detail__c coverageDetail = new Security_Scan_Detail__c();
            SecurityEvidenceType.setDetailType(
                coverageDetail,
                SecurityEvidenceType.INFERRED
            );
            coverageDetail.SecurityScan__c = scan.Id;
            coverageDetail.DetailKey__c =
                'req066-non-permission-coverage-' + String.valueOf(scan.Id);
            coverageDetail.Section__c = 'Data Exposure';
            coverageDetail.MetricKey__c = 'data_exfiltration.permission_set_source_coverage_gap';
            coverageDetail.DetailType__c = 'Source Coverage Gap';
            coverageDetail.Status__c = 'Review required';
            coverageDetail.ApiType__c = 'source_query_unavailable';
            coverageDetail.Count__c = 1;
            coverageDetail.RiskLevel__c = 'Medium';
            coverageDetail.Evidence__c = 'Safe unrelated-family evidence.';
            coverageDetail.Recommendation__c = 'Review source prerequisites manually.';
            coverageDetail.SensitiveDataRedacted__c = true;
            coverageDetail.RetainUntil__c = scan.RetainUntil__c;
            SecurityObservatoryTestAccess.insertRecord(coverageDetail);

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'data_exfiltration' },
                new List<String>()
            );

            Security_Scan_Detail__c statusRow = statusRowsByFamily(scan.Id)
                .get('data_exfiltration');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                statusRow.Status__c
            );
            System.assertEquals('metrics_observed', statusRow.ApiType__c);
        }
    }

    @IsTest
    static void failedFamilyPersistsScannerErrorWithoutRawValues() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            resetQueueableTestState();
            SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest.put(
                SecurityScanQueueable.SCANNER_CONNECTED_APPS,
                SecurityScanQueueable.REASON_FAMILY_EXECUTION_FAILED
            );
            Security_Scan__c scan = createQueuedScan('REQ039R-STATUS-FAILED');

            try {
                runQueueablePlanDirect(
                    scan.Id,
                    new List<String>{
                        SecurityScanQueueable.SCANNER_CONNECTED_APPS
                    }
                );

                Security_Scan__c completedScan = [
                    SELECT ScanStatus__c, ErrorCount__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    'Completed With Warnings',
                    completedScan.ScanStatus__c
                );
                System.assertEquals(1, completedScan.ErrorCount__c);

                Security_Scan_Detail__c connectedApps = statusRowsByFamily(
                        scan.Id
                    )
                    .get('connected_apps');
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                    connectedApps.Status__c
                );
                System.assertEquals(
                    'family_execution_failed',
                    connectedApps.ApiType__c
                );
                System.assertEquals(1, connectedApps.Count__c);
                assertDoesNotContainAny(
                    joinRowText(connectedApps),
                    new List<String>{
                        'Forced scanner failure',
                        'exception',
                        'stack_trace',
                        'raw_tooling'
                    }
                );

                SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus familyStatus = getFamilyStatus(
                    scan.Id,
                    'connected_apps'
                );
                System.assertEquals(
                    SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
                    familyStatus.evidenceState
                );
                System.assertEquals(
                    'family_execution_failed',
                    familyStatus.safeReasonCode
                );
            } finally {
                resetQueueableTestState();
            }
        }
    }

    @IsTest
    static void unknownDoesNotUseSummaryOrWarningCountTruth() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            String forbiddenSummary = String.join(
                new List<String>{
                    'tok' + 'en_fragment',
                    'sess' + 'ion_fragment',
                    SecurityIpTestInputs.IPV4,
                    'cred' + 'ential_fragment',
                    'cert' + 'ificate_body_fragment',
                    'private_key_fragment',
                    'auth_header_fragment',
                    'raw_tooling_response'
                },
                ' '
            );
            Security_Scan__c scan = createCompletedScan(
                'REQ039R-STATUS-UNKNOWN',
                7,
                9,
                forbiddenSummary
            );

            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                null,
                null
            );

            Security_Scan_Detail__c connectedApps = statusRowsByFamily(scan.Id)
                .get('connected_apps');
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
                connectedApps.Status__c
            );
            System.assertEquals('unknown_state', connectedApps.ApiType__c);
            assertDoesNotContainAny(
                joinRowText(connectedApps),
                new List<String>{
                    'tok' + 'en_fragment',
                    'sess' + 'ion_fragment',
                    SecurityIpTestInputs.IPV4,
                    'cred' + 'ential_fragment',
                    'cert' + 'ificate_body_fragment',
                    'private_key_fragment',
                    'auth_header_fragment',
                    'raw_tooling_response'
                }
            );
        }
    }

    @IsTest
    static void unsafeReasonCodesAreRejected() {
        List<String> unsafeReasons = new List<String>{
            'tok' + 'en_fragment',
            'sess' + 'ion_fragment',
            'raw_ip_fragment',
            'cred' + 'ential_fragment',
            'cert' + 'ificate_body_fragment',
            'private_key_fragment',
            'auth_header_fragment',
            'raw_tooling_response',
            'stack_trace_fragment',
            'scanner_message_fragment'
        };

        for (String unsafeReason : unsafeReasons) {
            System.assertEquals(
                null,
                SecurityFamilyStatusPersistService.normaliseSafeReasonCode(
                    unsafeReason
                ),
                'Unsafe reason code should be rejected: ' + unsafeReason
            );
        }

        System.assertEquals(
            'family_execution_failed',
            SecurityFamilyStatusPersistService.normaliseSafeReasonCode(
                'family_execution_failed'
            )
        );
        System.assertEquals(
            null,
            SecurityFamilyStatusPersistService.normaliseSafeReasonCode(
                'not_on_the_allowlist'
            )
        );
    }

    @IsTest
    static void failedFamilyReasonsFailClosedToExecutionFailure() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );

        System.runAs(operatorUser) {
            List<String> plannedKeys = new List<String>{ 'connected_apps' };
            List<String> failedKeys = new List<String>{ 'connected_apps' };

            Security_Scan__c omittedMapScan = createQueuedScan(
                'REQ070-FAILED-REASON-OMITTED'
            );
            SecurityFamilyStatusPersistService.persistForScan(
                omittedMapScan.Id,
                plannedKeys,
                failedKeys
            );
            assertFailedFamilyReason(
                omittedMapScan.Id,
                'family_execution_failed'
            );

            Security_Scan__c nullMapScan = createQueuedScan(
                'REQ070-FAILED-REASON-NULL'
            );
            SecurityFamilyStatusPersistService.persistForScan(
                nullMapScan.Id,
                plannedKeys,
                failedKeys,
                null
            );
            assertFailedFamilyReason(nullMapScan.Id, 'family_execution_failed');

            Map<String, String> rejectedReasonsByCorrelation = new Map<String, String>{
                'REQ070-FAILED-REASON-UNAPPROVED' => 'not_on_the_allowlist',
                'REQ070-FAILED-REASON-NONFAILURE' => 'metrics_observed',
                'REQ071-FAILED-REASON-READ-FAILURE' => 'family_evidence_read_failed',
                'REQ070-FAILED-REASON-RAW' => 'System.QueryException: SELECT Id FROM User'
            };
            for (String correlationId : rejectedReasonsByCorrelation.keySet()) {
                Security_Scan__c rejectedScan = createQueuedScan(correlationId);
                SecurityFamilyStatusPersistService.persistForScan(
                    rejectedScan.Id,
                    plannedKeys,
                    failedKeys,
                    new Map<String, String>{
                        'connected_apps' => rejectedReasonsByCorrelation.get(
                            correlationId
                        )
                    }
                );
                assertFailedFamilyReason(
                    rejectedScan.Id,
                    'family_execution_failed'
                );
                assertDoesNotContainAny(
                    joinRowText(
                        statusRowsByFamily(rejectedScan.Id)
                            .get('connected_apps')
                    ),
                    new List<String>{
                        rejectedReasonsByCorrelation.get(correlationId),
                        'SELECT Id FROM User',
                        'QueryException'
                    }
                );
            }
        }
    }

    @IsTest
    static void safeReasonAllowlistNormalisesWithoutBannedFragments() {
        List<String> safeReasonCodes = new List<String>{
            'metrics_observed',
            'zero_metrics_observed',
            'no_family_output',
            'selected_scan_omitted',
            'family_execution_failed',
            'source_query_failed',
            'source_query_unavailable',
            'source_not_exposed',
            'source_unavailable',
            'capacity_truncated',
            'retention_depth_reached_by_design',
            'source_visibility_limited',
            'permission_fields_not_discoverable',
            'permission_set_group_component_unavailable',
            'permission_set_group_component_query_unavailable',
            'permission_set_group_component_unresolved',
            'permission_set_group_name_unavailable',
            'permission_set_assignment_query_unavailable',
            'permission_set_group_assignment_query_unavailable',
            'permission_set_group_assignment_link_unavailable',
            'api_not_supported',
            'dependency_unavailable',
            'coverage_limited',
            'unsupported_org_feature',
            'unknown_state',
            'family_evidence_read_failed'
        };
        List<String> bannedFragments = new List<String>{
            'token',
            'session',
            'bearer',
            'authorization',
            'auth_header',
            'password',
            'secret',
            'private',
            'certificate_body',
            'raw_tooling',
            'stacktrace',
            'stack_trace',
            'credential',
            'client_secret',
            'refresh',
            'raw',
            'scanner',
            'message',
            'tooling',
            'response',
            'exception'
        };

        for (String safeReasonCode : safeReasonCodes) {
            System.assertEquals(
                safeReasonCode,
                SecurityFamilyStatusPersistService.normaliseSafeReasonCode(
                    safeReasonCode
                )
            );
            for (String bannedFragment : bannedFragments) {
                System.assertEquals(
                    false,
                    safeReasonCode.contains(bannedFragment),
                    'Approved reason must not contain banned fragment: ' +
                        safeReasonCode +
                        ' / ' +
                        bannedFragment
                );
            }
        }

        System.assertEquals(26, safeReasonCodes.size());
        System.assertEquals(
            null,
            SecurityFamilyStatusPersistService.normaliseSafeReasonCode(
                'conforming_but_unapproved'
            )
        );
        System.assertEquals(
            null,
            SecurityFamilyStatusPersistService.normaliseSafeReasonCode(
                'malformed/reason'
            )
        );
        System.assertEquals(
            null,
            SecurityFamilyStatusPersistService.normaliseSafeReasonCode(
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
            )
        );
    }

    private static void runQueueablePlanDirect(
        Id scanId,
        List<String> scannerKeys
    ) {
        SecurityScanQueueable queueable = new SecurityScanQueueable(
            scanId,
            scannerKeys,
            SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit()
        );
        Integer safetyCounter = 0;

        while (queueable != null) {
            System.assert(
                safetyCounter < 10,
                'Expected queueable chain to complete within the safety bound.'
            );
            SecurityScanQueueable.lastEnqueuedJobForTest = null;
            queueable.execute(null);
            queueable = SecurityScanQueueable.lastEnqueuedJobForTest;
            safetyCounter++;
        }
    }

    private static void resetQueueableTestState() {
        ConnectedAppScanner.resetTestState();
        SecurityScanQueueable.forcedScannerFailureReasonsByKeyForTest = new Map<String, String>();
        SecurityScanQueueable.forceFailScanFailureForTest = false;
        SecurityScanQueueable.lastEnqueuedJobForTest = null;
    }

    private static void assertFailedFamilyReason(
        Id scanId,
        String expectedReason
    ) {
        Security_Scan_Detail__c detail = statusRowsByFamily(scanId)
            .get('connected_apps');
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
            detail.Status__c
        );
        System.assertEquals(expectedReason, detail.ApiType__c);
        System.assertEquals(1, detail.Count__c);
    }

    private static Security_Scan__c createQueuedScan(String correlationId) {
        Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();

        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Queued';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now();
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = String.isBlank(sourceOrg.Org_Alias__c)
            ? sourceOrg.Name
            : sourceOrg.Org_Alias__c;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'REQ-039R status persistence test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c createCompletedScan(
        String correlationId,
        Integer errorCount,
        Integer warningCount,
        String summary
    ) {
        Security_Source_Org__c sourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();

        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-1);
        scan.CompletedAt__c = System.now();
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = errorCount;
        scan.WarningCount__c = warningCount;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = String.isBlank(sourceOrg.Org_Alias__c)
            ? sourceOrg.Name
            : sourceOrg.Org_Alias__c;
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = summary;
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static void insertMetric(
        Id scanId,
        String metricKey,
        Decimal numberValue
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = 'Connected Apps';
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = 'Connected Apps';
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = numberValue;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 10;
        metric.Evidence__c = 'REQ-039R safe metric evidence.';
        metric.Recommendation__c = 'Review manually.';
        SecurityObservatoryTestAccess.insertRecord(metric);
    }

    private static void insertCoverageDetail(
        Security_Scan__c scan,
        String metricKey,
        String detailType,
        String reasonCode,
        String detailKeySuffix
    ) {
        insertCoverageDetailWithStatus(
            scan,
            metricKey,
            detailType,
            reasonCode,
            detailKeySuffix,
            'Review required',
            'Medium'
        );
    }

    private static void insertCoverageDetailWithStatus(
        Security_Scan__c scan,
        String metricKey,
        String detailType,
        String reasonCode,
        String detailKeySuffix,
        String status,
        String riskLevel
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c =
            'req066-coverage-' +
            detailKeySuffix +
            '-' +
            String.valueOf(scan.Id);
        detail.Section__c = 'Permission Sets';
        detail.MetricKey__c = metricKey;
        detail.DetailType__c = detailType;
        detail.Status__c = status;
        detail.ApiType__c = reasonCode;
        detail.Count__c = 1;
        detail.RiskLevel__c = riskLevel;
        detail.Evidence__c = 'Safe bounded source-coverage evidence.';
        detail.Recommendation__c = 'Review source prerequisites manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scan.RetainUntil__c;
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void insertCoverageFinding(
        Security_Scan__c scan,
        String findingKey
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        finding.SecurityScan__c = scan.Id;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = findingKey;
        finding.Title__c = 'Permission Set Group source visibility limited';
        finding.Category__c = 'Permission Set';
        finding.Severity__c = 'Medium';
        finding.RiskScore__c = 40;
        finding.Status__c = 'New';
        finding.Evidence__c = 'Safe bounded optional-source evidence.';
        finding.Recommendation__c = 'Review source prerequisites manually.';
        finding.ObservedAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.RetainUntil__c = scan.RetainUntil__c;
        finding.SourceObjectApiName__c = 'PermissionSetGroup';
        SecurityObservatoryTestAccess.insertFindings(
            new List<Security_Finding__c>{ finding }
        );
    }

    private static SecurityScanResult.AssetRecord buildConnectedAppAsset(
        String assetKey,
        String name,
        String sourceRecordId
    ) {
        SecurityScanResult.AssetRecord assetRecord = new SecurityScanResult.AssetRecord();
        assetRecord.assetKey = assetKey;
        assetRecord.assetName = name;
        assetRecord.assetType = 'Connected App';
        assetRecord.assetStatus = 'Active';
        assetRecord.sourceObjectApiName = 'ConnectedApplication';
        assetRecord.sourceRecordId = sourceRecordId;
        assetRecord.sourceRecordName = name;
        assetRecord.externalSystem = 'Salesforce';
        assetRecord.authenticationType = 'OAuth 2.0';
        assetRecord.publiclyExposed = false;
        assetRecord.riskLevel = 'Unknown';
        assetRecord.snapshotHash = EncodingUtil.convertToHex(
            Crypto.generateDigest(
                'SHA-256',
                Blob.valueOf(
                    assetRecord.assetKey +
                        '|' +
                        assetRecord.assetName +
                        '|' +
                        assetRecord.assetStatus +
                        '|' +
                        assetRecord.sourceObjectApiName +
                        '|' +
                        assetRecord.sourceRecordId +
                        '|' +
                        assetRecord.externalSystem +
                        '|' +
                        assetRecord.authenticationType +
                        '|' +
                        assetRecord.publiclyExposed
                )
            )
        );
        return assetRecord;
    }

    private static Map<String, Security_Scan_Detail__c> statusRowsByFamily(
        Id scanId
    ) {
        Map<String, Security_Scan_Detail__c> rowsByFamily = new Map<String, Security_Scan_Detail__c>();
        for (Security_Scan_Detail__c detail : [
            SELECT
                DetailKey__c,
                Section__c,
                MetricKey__c,
                DetailType__c,
                Status__c,
                ApiType__c,
                Count__c,
                RiskLevel__c,
                Evidence_Type__c,
                Evidence__c,
                Recommendation__c,
                SensitiveDataRedacted__c,
                RetainUntil__c,
                Source_Org__c
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :scanId
                AND DetailType__c = 'Scanner Family Evidence Status'
            ORDER BY MetricKey__c
        ]) {
            String familyKey = detail.MetricKey__c
                .replace('scanner_family.', '')
                .replace('.status', '');
            rowsByFamily.put(familyKey, detail);
        }
        return rowsByFamily;
    }

    private static SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus getFamilyStatus(
        Id scanId,
        String familyKey
    ) {
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scanId
            )
        ) {
            if (status.familyKey == familyKey) {
                return status;
            }
        }
        System.assert(false, 'Expected family status for ' + familyKey);
        return null;
    }

    private static Integer catalogueSize() {
        return SecurityScannerFamilyEvidenceService.getFamilyCatalogue().size();
    }

    private static Decimal metricValue(Id scanId, String metricKey) {
        return [
            SELECT NumberValue__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId AND MetricKey__c = :metricKey
            WITH USER_MODE
            LIMIT 1
        ].NumberValue__c;
    }

    private static void assertStatusRowShape(
        Security_Scan_Detail__c detail,
        Security_Scan__c scan,
        String familyKey,
        String reasonCode
    ) {
        System.assertNotEquals(null, detail);
        System.assertEquals('Scanner Family Evidence', detail.Section__c);
        System.assertEquals(
            'Scanner Family Evidence Status',
            detail.DetailType__c
        );
        System.assertEquals(
            'scanner_family.' + familyKey + '.status',
            detail.MetricKey__c
        );
        System.assertEquals(reasonCode, detail.ApiType__c);
        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            detail.Evidence_Type__c
        );
        System.assertEquals(true, detail.SensitiveDataRedacted__c);
        System.assertEquals(scan.RetainUntil__c, detail.RetainUntil__c);
        System.assertEquals(scan.Source_Org__c, detail.Source_Org__c);
        System.assert(detail.DetailKey__c.contains(String.valueOf(scan.Id)));
        System.assert(detail.DetailKey__c.contains(familyKey));
        assertDoesNotContainAny(
            joinRowText(detail),
            new List<String>{ 'Pass', 'Compliance', 'release gate' }
        );
    }

    private static String joinRowText(Security_Scan_Detail__c detail) {
        return String.join(
            new List<String>{
                String.valueOf(detail.DetailKey__c),
                String.valueOf(detail.Section__c),
                String.valueOf(detail.MetricKey__c),
                String.valueOf(detail.DetailType__c),
                String.valueOf(detail.Status__c),
                String.valueOf(detail.ApiType__c),
                String.valueOf(detail.RiskLevel__c),
                String.valueOf(detail.Evidence__c),
                String.valueOf(detail.Recommendation__c)
            },
            '|'
        );
    }

    private static void assertDoesNotContainAny(
        String value,
        List<String> forbiddenFragments
    ) {
        String lowerValue = String.valueOf(value).toLowerCase();
        for (String forbiddenFragment : forbiddenFragments) {
            System.assertEquals(
                false,
                lowerValue.contains(
                    String.valueOf(forbiddenFragment).toLowerCase()
                ),
                'Unexpected fragment persisted: ' + forbiddenFragment
            );
        }
    }
}
