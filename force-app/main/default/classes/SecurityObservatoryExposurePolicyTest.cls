@IsTest
private class SecurityObservatoryExposurePolicyTest {
    @IsTest
    static void defaultExposureLevelResolvesToTopIssues() {
        Test.startTest();
        String exposureLevel = SecurityObservatoryExposurePolicy.getEffectiveExposureLevel();
        Boolean topIssues = SecurityObservatoryExposurePolicy.isTopIssues();
        Test.stopTest();

        System.assertEquals('TopIssues', exposureLevel);
        System.assertEquals(true, topIssues);
        System.assertEquals(
            false,
            SecurityObservatoryExposurePolicy.isBalanced()
        );
        System.assertEquals(
            false,
            SecurityObservatoryExposurePolicy.isEverything()
        );
    }

    @IsTest
    static void invalidOrMissingExposureFallsBackSafely() {
        SecurityObservatorySettingsService.EffectiveSettings missingSettings = null;
        SecurityObservatorySettingsService.EffectiveSettings invalidSettings = buildSettings(
            'Nope'
        );

        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(missingSettings)
        );

        try {
            System.assertEquals(
                'TopIssues',
                SecurityObservatoryExposurePolicy.getEffectiveExposureLevel()
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.isTopIssues()
            );
        } finally {
            restoreProvider(originalProvider);
        }

        originalProvider = applyProvider(
            new StubExposureSettingsProvider(invalidSettings)
        );

        try {
            System.assertEquals(
                'TopIssues',
                SecurityObservatoryExposurePolicy.getEffectiveExposureLevel()
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.isTopIssues()
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void topIssuesPermitsHighValueAndHighRiskEvidence() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('TopIssues'))
        );

        try {
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreMetric(
                    'healthcheck.score',
                    'Info'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreFinding(
                    'Connected App',
                    'Medium',
                    'connected_app.no_owner'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreDetail(
                    'User',
                    'Inactive User Current Session',
                    'Critical'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.isHighRiskSeverity('Critical')
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.isHighValueCategory(
                    'Connected App'
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void topIssuesBlocksLowValueNoisyDetail() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('TopIssues'))
        );

        try {
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreDetail(
                    'Other',
                    'Inventory Row',
                    'Info'
                )
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldDisplayDetail(
                    'Other',
                    'Inventory Row',
                    'Info'
                )
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreMetric(
                    'users.active_count',
                    'Info'
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void balancedPermitsSupportingDetail() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('Balanced'))
        );

        try {
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.isBalanced()
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreDetail(
                    'User',
                    'Login Access Summary',
                    'Info'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldDisplayDetail(
                    'User',
                    'Login Access Summary',
                    'Info'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreMetric(
                    'sessions.active_count',
                    'Info'
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void topIssuesAppliesIdentityScanStorageRules() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('TopIssues'))
        );

        try {
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreAuthSessionMetric(
                    'sessions.active_count',
                    'Info'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryMetric(
                    'logins.failed_count',
                    'Medium'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryMetric(
                    'logins.total_attempt_count',
                    'Info'
                )
            );
            for (
                String metricKey : new List<String>{
                    'logins.total_attempt_count',
                    'logins.success_count',
                    'logins.failed_count',
                    'logins.unique_user_count',
                    'logins.users_with_failed_login_count',
                    'logins.api_attempt_count',
                    'logins.sso_attempt_count',
                    'logins.unknown_country_count',
                    'logins.legacy_tls_count'
                }
            ) {
                System.assertEquals(
                    true,
                    SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryMetric(
                        metricKey,
                        'Info'
                    ),
                    metricKey
                );
            }
            System.assertEquals(
                25,
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(1000)
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreAuthSessionFinding(
                    'Critical',
                    'sessions.inactive_user_current_session'
                )
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFinding(
                    'Medium',
                    'login.failed_attempts_detected'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFinding(
                    'High',
                    'login.failed_attempts_detected'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreAuthSessionInactiveCurrentSessionDetail()
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFailedUserDetail()
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryRecordReference()
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryClientContext()
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void balancedAppliesIdentitySupportingDetailRules() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('Balanced'))
        );

        try {
            System.assertEquals(
                1000,
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(1000)
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryMetric(
                    'logins.total_attempt_count',
                    'Info'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFinding(
                    'Medium',
                    'login.failed_attempts_detected'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFailedUserDetail()
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryRecordReference()
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryClientContext()
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void topIssuesAppliesOauthStorageRules() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('TopIssues'))
        );

        try {
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthMetric(
                    'oauth.active_token_count',
                    'Info'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthMetric(
                    'oauth.stale_token_count',
                    'High'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                    'High',
                    'oauth.stale_token_90_days'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                    'Critical',
                    'oauth.inactive_user_token'
                )
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                    'Low',
                    'oauth.low_signal'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthInactiveUserDetail()
            );
            System.assertEquals(
                25,
                SecurityObservatoryExposurePolicy.getOAuthAssetUsageRetentionTarget(
                    30
                )
            );
            System.assertEquals(
                5,
                SecurityObservatoryExposurePolicy.getOAuthAssetUsageRetentionTarget(
                    5
                )
            );
            System.assertEquals(
                0,
                SecurityObservatoryExposurePolicy.getOAuthAssetUsageRetentionTarget(
                    0
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void topIssuesAppliesConnectedAppSparseSnapshotRules() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('TopIssues'))
        );

        try {
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppMetric(
                    'connected_apps.total_count',
                    'Info'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    'New'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    'Changed'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    'Removed'
                )
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    'Unchanged'
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void balancedAppliesOauthSupportingUsageRules() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('Balanced'))
        );

        try {
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthMetric(
                    'oauth.apps_with_tokens_count',
                    'Info'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                    'High',
                    'oauth.stale_token_90_days'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthInactiveUserDetail()
            );
            System.assertEquals(
                30,
                SecurityObservatoryExposurePolicy.getOAuthAssetUsageRetentionTarget(
                    30
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void balancedKeepsConnectedAppSparseSnapshots() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('Balanced'))
        );

        try {
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppMetric(
                    'connected_apps.total_count',
                    'Info'
                )
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    'Unchanged'
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    'Removed'
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void everythingPermitsCurrentFullDetailBehavior() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('Everything'))
        );

        try {
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.isEverything()
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreMetric(null, null)
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreFinding(
                    null,
                    null,
                    null
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreDetail('', '', '')
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldDisplayDetail(
                    '',
                    '',
                    ''
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFailedUserDetail()
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryRecordReference()
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryClientContext()
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthMetric(
                    null,
                    null
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                    null,
                    null
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreOAuthInactiveUserDetail()
            );
            System.assertEquals(
                30,
                SecurityObservatoryExposurePolicy.getOAuthAssetUsageRetentionTarget(
                    30
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppMetric(
                    null,
                    null
                )
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                    'Unchanged'
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void nullOrBlankInputsFailClosedOutsideEverything() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('TopIssues'))
        );

        try {
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreMetric(null, null)
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreFinding('', '', '')
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreDetail(
                    ' ',
                    null,
                    ' '
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }

        originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('Balanced'))
        );

        try {
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreMetric('', ' ')
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldStoreFinding(
                    null,
                    ' ',
                    null
                )
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.shouldDisplayDetail(
                    '',
                    '',
                    null
                )
            );
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void policyHasNoDmlOrCalloutSideEffects() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('Balanced'))
        );

        try {
            Test.startTest();
            SecurityObservatoryExposurePolicy.shouldStoreMetric(
                'connected_apps.total_count',
                'Info'
            );
            SecurityObservatoryExposurePolicy.shouldStoreFinding(
                'Connected App',
                'Low',
                'connected_app.summary'
            );
            SecurityObservatoryExposurePolicy.shouldStoreDetail(
                'User',
                'Login Access Summary',
                'Info'
            );
            SecurityObservatoryExposurePolicy.shouldStoreAuthSessionMetric(
                'sessions.active_count',
                'Info'
            );
            SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryFailedUserDetail();
            SecurityObservatoryExposurePolicy.shouldStoreLoginHistoryClientContext();
            SecurityObservatoryExposurePolicy.shouldStoreOAuthMetric(
                'oauth.active_token_count',
                'Info'
            );
            SecurityObservatoryExposurePolicy.shouldStoreOAuthFinding(
                'High',
                'oauth.stale_token_90_days'
            );
            SecurityObservatoryExposurePolicy.getOAuthAssetUsageRetentionTarget(
                30
            );
            SecurityObservatoryExposurePolicy.shouldStoreConnectedAppMetric(
                'connected_apps.total_count',
                'Info'
            );
            SecurityObservatoryExposurePolicy.shouldStoreConnectedAppSnapshot(
                'Changed'
            );
            Integer dmlStatements = Limits.getDmlStatements();
            Integer callouts = Limits.getCallouts();
            Test.stopTest();

            System.assertEquals(0, dmlStatements);
            System.assertEquals(0, callouts);
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void scanExecutionBindingUsesPersistedEvidenceLevel() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('Everything'))
        );

        try {
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                'TopIssues'
            );
            System.assertEquals(
                'TopIssues',
                SecurityObservatoryExposurePolicy.getEffectiveExposureLevel()
            );
            System.assertEquals(
                25,
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(1000)
            );
        } finally {
            SecurityObservatoryExposurePolicy.bindScanExecutionExposureLevel(
                null
            );
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void topIssuesCapIsSharedAndPriorityIsDeterministic() {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProvider(
            new StubExposureSettingsProvider(buildSettings('TopIssues'))
        );

        try {
            System.assertEquals(
                25,
                SecurityObservatoryExposurePolicy.TOP_ISSUES_RETAINED_ROW_CAP
            );
            System.assertEquals(
                25,
                SecurityObservatoryExposurePolicy.getRetainedRowLimit(1000)
            );
            System.assertEquals(
                true,
                SecurityObservatoryExposurePolicy.isTopIssues('TopIssues')
            );
            System.assertEquals(
                false,
                SecurityObservatoryExposurePolicy.isTopIssues(null),
                'Persisted-level checks must not reinterpret legacy blank scans as TopIssues.'
            );

            List<Security_Finding__c> findings = new List<Security_Finding__c>();
            for (Integer index = 29; index >= 0; index--) {
                findings.add(
                    new Security_Finding__c(
                        FindingKey__c = 'finding-' +
                            (index < 10 ? '0' : '') +
                            index,
                        Severity__c = index == 29 ? 'Critical' : 'Low',
                        Title__c = 'Finding ' + index
                    )
                );
            }

            List<Security_Finding__c> retainedFindings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
                findings
            );
            System.assertEquals(25, retainedFindings.size());
            System.assertEquals('Critical', retainedFindings[0].Severity__c);
            System.assertEquals(
                'finding-00',
                retainedFindings[1].FindingKey__c
            );
            System.assertEquals(
                'finding-23',
                retainedFindings[24].FindingKey__c
            );

            for (Integer index = 30; index < 60; index++) {
                findings.add(
                    new Security_Finding__c(
                        FindingKey__c = 'finding-' + index,
                        Severity__c = 'Low',
                        Title__c = 'Finding ' + index
                    )
                );
            }
            SecurityObservatoryExposurePolicy.trimTopIssuesFindingCandidates(
                findings
            );
            System.assertEquals(
                25,
                findings.size(),
                'Top Issues collection must keep a bounded deterministic candidate set before final DML retention.'
            );
            System.assertEquals('Critical', findings[0].Severity__c);

            List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
            for (Integer index = 29; index >= 0; index--) {
                details.add(
                    new Security_Scan_Detail__c(
                        DetailKey__c = 'detail-' +
                            (index < 10 ? '0' : '') +
                            index,
                        RiskLevel__c = index == 29 ? 'High' : 'Info'
                    )
                );
            }
            List<Security_Scan_Detail__c> retainedDetails = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                details
            );
            System.assertEquals(25, retainedDetails.size());
            System.assertEquals('High', retainedDetails[0].RiskLevel__c);
            System.assertEquals('detail-00', retainedDetails[1].DetailKey__c);
        } finally {
            restoreProvider(originalProvider);
        }
    }

    @IsTest
    static void balancedAndEverythingKeepSourceRowLimits() {
        System.assertEquals(
            25,
            SecurityObservatoryExposurePolicy.getRetainedRowLimit(
                'TopIssues',
                1000
            )
        );
        System.assertEquals(
            1000,
            SecurityObservatoryExposurePolicy.getRetainedRowLimit(
                'Balanced',
                1000
            )
        );
        System.assertEquals(
            1000,
            SecurityObservatoryExposurePolicy.getRetainedRowLimit(
                'Everything',
                1000
            )
        );
    }

    private class StubExposureSettingsProvider extends SecurityObservatoryExposurePolicy.ExposureSettingsProvider {
        private SecurityObservatorySettingsService.EffectiveSettings settings;

        StubExposureSettingsProvider(
            SecurityObservatorySettingsService.EffectiveSettings settings
        ) {
            this.settings = settings;
        }

        protected override SecurityObservatorySettingsService.EffectiveSettings getEffectiveSettings() {
            return settings;
        }
    }

    private static SecurityObservatoryExposurePolicy.ExposureSettingsProvider applyProvider(
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider stubProvider
    ) {
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = SecurityObservatoryExposurePolicy.settingsProvider;
        SecurityObservatoryExposurePolicy.settingsProvider = stubProvider;
        return originalProvider;
    }

    private static void restoreProvider(
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider
    ) {
        SecurityObservatoryExposurePolicy.settingsProvider = originalProvider;
    }

    private static SecurityObservatorySettingsService.EffectiveSettings buildSettings(
        String exposureLevel
    ) {
        SecurityObservatorySettingsService.EffectiveSettings settings = new SecurityObservatorySettingsService.EffectiveSettings();
        settings.retentionCompletedScans = 4;
        settings.maxRetentionCompletedScans = 10;
        settings.preserveMonthlyBaseline = true;
        settings.scanCadence = 'Monthly';
        settings.exposureLevel = exposureLevel;
        settings.allowEverythingInProduction = false;
        settings.isActive = true;
        settings.isProduction = false;
        settings.configuredRecordFound = true;
        settings.usingFallback = false;
        settings.warnings = new List<String>();
        return settings;
    }
}
