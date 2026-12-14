@IsTest
private class SecurityObservatorySettingsServiceTest {
    private static final SecurityOrgClassificationService.OrgClassification PRODUCTION = SecurityOrgClassificationService.OrgClassification.Production;
    private static final SecurityOrgClassificationService.OrgClassification SANDBOX = SecurityOrgClassificationService.OrgClassification.Sandbox;
    private static final SecurityOrgClassificationService.OrgClassification DEVELOPER_EDITION = SecurityOrgClassificationService.OrgClassification.DeveloperEdition;
    private static final SecurityOrgClassificationService.OrgClassification UNKNOWN = SecurityOrgClassificationService.OrgClassification.Unknown;

    @IsTest
    static void getEffectiveSettingsUsesDefaultMetadataRecord() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
                SANDBOX
            )
        );

        System.assertEquals(3, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals(true, result.preserveMonthlyBaseline);
        System.assertEquals('Monthly', result.scanCadence);
        System.assertEquals('TopIssues', result.exposureLevel);
        System.assertEquals(false, result.allowEverythingInProduction);
        System.assertEquals(true, result.isActive);
        System.assertEquals('Sandbox', result.orgClassification);
        System.assertEquals(false, result.isProduction);
        System.assertEquals(true, result.configuredRecordFound);
        System.assertEquals(false, result.runtimeOverrideFound);
        System.assertEquals(
            'Custom Metadata baseline',
            result.configurationSource
        );
        System.assertEquals(false, result.usingFallback);
    }

    @IsTest
    static void getEffectiveSettingsUsesActiveRuntimeOverride() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
                SANDBOX,
                buildRuntimeOverride(
                    true,
                    'Balanced',
                    'Weekly',
                    4,
                    10,
                    false,
                    false
                )
            )
        );

        System.assertEquals(true, result.runtimeOverrideFound);
        System.assertEquals('Runtime override', result.configurationSource);
        System.assertEquals('Balanced', result.exposureLevel);
        System.assertEquals('Weekly', result.scanCadence);
        System.assertEquals(4, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals(false, result.preserveMonthlyBaseline);
        System.assertEquals(false, result.usingFallback);
    }

    @IsTest
    static void getEffectiveSettingsUsesMetadataWhenRuntimeOverrideIsInactive() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
                SANDBOX,
                buildRuntimeOverride(
                    false,
                    'Everything',
                    'Weekly',
                    1,
                    1,
                    false,
                    true
                )
            )
        );

        System.assertEquals(true, result.runtimeOverrideFound);
        System.assertEquals(
            'Custom Metadata baseline',
            result.configurationSource
        );
        System.assertEquals('TopIssues', result.exposureLevel);
        System.assertEquals('Monthly', result.scanCadence);
        System.assertEquals(false, result.usingFallback);
        System.assertEquals(
            false,
            hasWarning(result, 'inactive'),
            'Choosing installed defaults is a valid state and must not emit a warning.'
        );
    }

    @IsTest
    static void schedulerOnlyInactiveConfigIsNotAStoredOrganisationOverride() {
        Security_Observatory_Config__c schedulerOnlyConfig = buildRuntimeOverride(
            false,
            'TopIssues',
            'Monthly',
            3,
            10,
            true,
            false
        );
        SecurityObservatorySettingsService.EffectiveSettings effectiveResult = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 10, true, 'Monthly', 'TopIssues', false, true),
                SANDBOX,
                schedulerOnlyConfig
            )
        );

        System.assertEquals(false, effectiveResult.runtimeOverrideFound);
        System.assertEquals(
            'Custom Metadata baseline',
            effectiveResult.configurationSource
        );
        System.assertEquals('TopIssues', effectiveResult.exposureLevel);
        System.assertEquals(3, effectiveResult.retentionCompletedScans);
        System.assertEquals(10, effectiveResult.maxRetentionCompletedScans);

        SecurityObservatorySettingsService.AdminConfigurationView view = runConfigurationWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 10, true, 'Monthly', 'TopIssues', false, true),
                SANDBOX,
                schedulerOnlyConfig
            )
        );
        System.assertEquals(false, view.runtimeOverrideFound);
        System.assertEquals(false, view.configuredIsActive);
        System.assertEquals(
            'Custom Metadata baseline',
            view.configurationSource
        );
        System.assertEquals(false, view.usingFallback);
    }

    @IsTest
    static void getEffectiveSettingsFallsBackWhenMetadataIsMissing() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(null, SANDBOX)
        );

        System.assertEquals(3, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals('Monthly', result.scanCadence);
        System.assertEquals('TopIssues', result.exposureLevel);
        System.assertEquals(false, result.configuredRecordFound);
        System.assertEquals(true, result.usingFallback);
        System.assert(
            hasWarning(result, 'no active Default metadata record was found')
        );
    }

    @IsTest
    static void retentionDefaultsAreClassificationAware() {
        assertRetentionDefault(PRODUCTION, 3);
        assertRetentionDefault(SANDBOX, 3);
        assertRetentionDefault(DEVELOPER_EDITION, 1);
        assertRetentionDefault(UNKNOWN, 1);
    }

    @IsTest
    static void getEffectiveSettingsFallsBackWhenMetadataReadThrows() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new ThrowingSettingsProvider(SANDBOX)
        );

        System.assertEquals(3, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals('Monthly', result.scanCadence);
        System.assertEquals('TopIssues', result.exposureLevel);
        System.assertEquals(false, result.configuredRecordFound);
        System.assertEquals(true, result.usingFallback);
        System.assert(hasWarning(result, 'metadata could not be read'));
    }

    @IsTest
    static void getEffectiveSettingsFallsBackWhenRuntimeReadThrows() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new RuntimeThrowingSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
                SANDBOX
            )
        );

        System.assertEquals('TopIssues', result.exposureLevel);
        System.assertEquals('Sandbox', result.orgClassification);
        System.assertEquals(true, result.usingFallback);
        System.assert(hasWarning(result, 'saved settings could not be read'));
    }

    @IsTest
    static void getEffectiveSettingsFallsBackWhenDefaultRecordIsInactive() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, false),
                SANDBOX
            )
        );

        System.assertEquals(true, result.usingFallback);
        System.assertEquals(false, result.configuredRecordFound);
        System.assert(hasWarning(result, 'metadata record is inactive'));
    }

    @IsTest
    static void getEffectiveSettingsClampsRetentionLowerBound() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(0, 3, true, 'Monthly', 'TopIssues', false, true),
                SANDBOX
            )
        );

        System.assertEquals(3, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals(true, result.usingFallback);
        System.assert(
            hasWarning(result, 'outside the supported range of 1 to 10')
        );
    }

    @IsTest
    static void getEffectiveSettingsClampsRetentionUpperBound() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(11, 3, true, 'Monthly', 'TopIssues', false, true),
                SANDBOX
            )
        );

        System.assertEquals(3, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals(true, result.usingFallback);
    }

    @IsTest
    static void getEffectiveSettingsRejectsFractionalRetention() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3.5, 3, true, 'Monthly', 'TopIssues', false, true),
                DEVELOPER_EDITION
            )
        );

        System.assertEquals(1, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals(true, result.usingFallback);
    }

    @IsTest
    static void getEffectiveSettingsDefaultsBlankRetentionAndCanonicalisesSafeText() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(
                    null,
                    null,
                    null,
                    ' weekly ',
                    ' balanced ',
                    null,
                    true
                ),
                SANDBOX
            )
        );

        System.assertEquals(3, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals(
            false,
            result.preserveMonthlyBaseline,
            'Preserve monthly baseline should default to false when its configured value is blank.'
        );
        System.assertEquals('Weekly', result.scanCadence);
        System.assertEquals('Balanced', result.exposureLevel);
        System.assertEquals(
            false,
            result.allowEverythingInProduction,
            'Allow Everything in Production should default to false when its configured value is blank.'
        );
        System.assertEquals(
            true,
            result.configuredRecordFound,
            'The packaged Custom Metadata baseline should remain a configured record when retention is blank.'
        );
        System.assertEquals(
            false,
            result.usingFallback,
            'A blank retention value in the packaged baseline should use the org-classification default without entering fallback.'
        );
        System.assertEquals(
            false,
            hasWarning(result, 'Recent completed scans to keep was blank'),
            'A blank retention value in the packaged baseline should not emit the legacy blank-retention warning.'
        );
    }

    @IsTest
    static void compatibilityMaximumDoesNotOverrideValidSelection() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(4, 99, true, 'Manual', 'TopIssues', false, true),
                SANDBOX
            )
        );

        System.assertEquals(4, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals('Manual', result.scanCadence);
        System.assertEquals(false, result.usingFallback);
    }

    @IsTest
    static void getEffectiveSettingsFallsBackForInvalidExposure() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'Nope', false, true),
                SANDBOX
            )
        );

        System.assertEquals('TopIssues', result.exposureLevel);
        System.assertEquals(true, result.usingFallback);
    }

    @IsTest
    static void getEffectiveSettingsFallsBackForInvalidCadence() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Nightly', 'TopIssues', false, true),
                SANDBOX
            )
        );

        System.assertEquals('Monthly', result.scanCadence);
        System.assertEquals(true, result.usingFallback);
        System.assert(hasWarning(result, 'Intended scan cadence was invalid'));
    }

    @IsTest
    static void getEffectiveSettingsBlocksEverythingInProductionWithoutOverride() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'Everything', false, true),
                PRODUCTION
            )
        );

        System.assertEquals(true, result.isProduction);
        System.assertEquals('Production', result.orgClassification);
        System.assertEquals('TopIssues', result.exposureLevel);
        System.assertEquals(true, result.usingFallback);
        System.assert(hasWarning(result, 'blocked in production'));
        String warningText = String.join(result.warnings, '|');
        System.assert(warningText.contains('Exposure level'));
        System.assert(warningText.contains('Allow everything in production'));
        System.assertEquals(false, warningText.contains('ExposureLevel__c'));
        System.assertEquals(
            false,
            warningText.contains('AllowEverythingInProduction__c')
        );
    }

    @IsTest
    static void getEffectiveSettingsAllowsEverythingInSandboxWhenConfigured() {
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Weekly', 'Everything', false, true),
                SANDBOX
            )
        );

        System.assertEquals(false, result.isProduction);
        System.assertEquals('Sandbox', result.orgClassification);
        System.assertEquals('Weekly', result.scanCadence);
        System.assertEquals('Everything', result.exposureLevel);
        System.assertEquals(false, result.allowEverythingInProduction);
    }

    @IsTest
    static void standaloneAdminReadsPackagedBaselineAndSavesRuntimeOverride() {
        User adminUser = createStandaloneAdminUser('setbase');
        User persistedAdminUser = [
            SELECT
                Profile.Name,
                Profile.PermissionsModifyAllData,
                Profile.PermissionsViewAllData
            FROM User
            WHERE Id = :adminUser.Id
        ];
        List<PermissionSetAssignment> assignments = [
            SELECT PermissionSet.Name
            FROM PermissionSetAssignment
            WHERE
                AssigneeId = :adminUser.Id
                AND PermissionSet.Name LIKE 'Security_Observatory_%'
            ORDER BY PermissionSet.Name
        ];
        List<String> assignedPermissionSetNames = new List<String>();
        for (PermissionSetAssignment assignment : assignments) {
            assignedPermissionSetNames.add(assignment.PermissionSet.Name);
        }
        String assignmentMessage = String.join(
            assignedPermissionSetNames,
            ', '
        );
        Set<String> assignedPermissionSetNameSet = new Set<String>(
            assignedPermissionSetNames
        );
        List<String> prohibitedPermissionSetNameSuffixes = new List<String>{
            'Viewer',
            'Operator',
            'Settings_Manager',
            'Governance_Editor',
            'Finance_Read',
            'Finance_Edit',
            'Finance'
        };
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

        System.assertNotEquals(
            'System Administrator',
            persistedAdminUser.Profile.Name
        );
        System.assertEquals(
            false,
            persistedAdminUser.Profile.PermissionsModifyAllData
        );
        System.assertEquals(
            false,
            persistedAdminUser.Profile.PermissionsViewAllData
        );
        System.assertEquals(1, assignments.size(), assignmentMessage);
        System.assertEquals(
            'Security_Observatory_Admin',
            assignments[0].PermissionSet.Name,
            assignmentMessage
        );
        for (
            String prohibitedPermissionSetNameSuffix : prohibitedPermissionSetNameSuffixes
        ) {
            String prohibitedPermissionSetName =
                'Security_Observatory_' + prohibitedPermissionSetNameSuffix;
            System.assertEquals(
                false,
                assignedPermissionSetNameSet.contains(
                    prohibitedPermissionSetName
                ),
                assignmentMessage
            );
        }

        try {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = new ClassificationOnlySettingsProvider(
                DEVELOPER_EDITION
            );

            System.runAs(adminUser) {
                assertRuntimeConfigFieldWriteAccess();

                SecurityObservatorySettingsService.AdminConfigurationView baseline = SecurityObservatoryController.getAdminConfiguration();
                System.assertEquals(true, baseline.baselineRecordFound);
                System.assertEquals(true, baseline.defaultRecordFound);
                System.assertEquals(true, baseline.configuredRecordFound);
                System.assertEquals(false, baseline.runtimeOverrideFound);
                System.assertEquals(
                    'Custom Metadata baseline',
                    baseline.configurationSource
                );
                System.assertEquals(false, baseline.usingFallback);
                System.assertEquals(
                    false,
                    hasWarning(baseline.warnings, 'metadata could not be read')
                );
                System.assert(
                    new Set<String>{ 'TopIssues', 'Balanced', 'Everything' }
                        .contains(baseline.effectiveExposureLevel)
                );
                System.assert(
                    new Set<String>{ 'Manual', 'Monthly', 'Weekly' }
                        .contains(baseline.effectiveScanCadence)
                );
                System.assertEquals(
                    'DeveloperEdition',
                    baseline.orgClassification
                );
                System.assertEquals(
                    null,
                    baseline.configuredRetentionCompletedScans
                );
                System.assertEquals(
                    1,
                    baseline.effectiveRetentionCompletedScans
                );
                System.assertEquals(
                    10,
                    baseline.configuredMaxRetentionCompletedScans
                );
                System.assertEquals(
                    10,
                    baseline.effectiveMaxRetentionCompletedScans
                );
                System.assertNotEquals(
                    null,
                    baseline.effectivePreserveMonthlyBaseline
                );
                System.assertNotEquals(
                    null,
                    baseline.effectiveAllowEverythingInProduction
                );

                SecurityObservatorySettingsService.EffectiveSettings cachedBaseline = SecurityObservatorySettingsService.getEffectiveSettings();
                System.assertEquals('TopIssues', cachedBaseline.exposureLevel);
                System.assertEquals(1, cachedBaseline.retentionCompletedScans);

                Map<String, Object> saveRequest = validSaveRequestMap();
                saveRequest.put('defaultEvidenceLevel', 'Everything');
                saveRequest.put('retentionCompletedScans', 10);
                saveRequest.put('maxRetentionCompletedScans', 10);
                SecurityObservatorySettingsService.AdminConfigurationView savedOverride = SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(saveRequest)
                );
                System.assertEquals(true, savedOverride.runtimeOverrideFound);
                System.assertEquals(
                    'Runtime override',
                    savedOverride.configurationSource
                );
                System.assertEquals(false, savedOverride.usingFallback);
                System.assertEquals(
                    'Everything',
                    savedOverride.effectiveExposureLevel
                );
                System.assertEquals(
                    10,
                    savedOverride.effectiveRetentionCompletedScans
                );
                System.assertEquals(
                    10,
                    savedOverride.effectiveMaxRetentionCompletedScans
                );

                SecurityObservatorySettingsService.EffectiveSettings refreshedOverride = SecurityObservatorySettingsService.getEffectiveSettings();
                System.assertEquals(
                    'Everything',
                    refreshedOverride.exposureLevel
                );
                System.assertEquals(
                    10,
                    refreshedOverride.retentionCompletedScans
                );
                SecurityScanRetentionPolicyService.RetentionPolicyResult everythingPolicy = SecurityScanRetentionPolicyService.resolve(
                    refreshedOverride.orgClassification,
                    refreshedOverride.exposureLevel,
                    refreshedOverride.retentionCompletedScans
                );
                System.assertEquals(true, everythingPolicy.available);
                System.assertEquals(1, everythingPolicy.completedTreeCap);

                Security_Observatory_Config__c scheduledState = [
                    SELECT Id
                    FROM Security_Observatory_Config__c
                    WHERE Name = 'Default'
                    LIMIT 1
                ];
                scheduledState.ScheduledScansEnabled__c = true;
                scheduledState.ScheduledScanFrequency__c = 'Weekly';
                scheduledState.ScheduledScanLastRunAt__c = Datetime.newInstanceGMT(
                    2026,
                    1,
                    2,
                    3,
                    4,
                    5
                );
                scheduledState.ScheduledScanLastOutcome__c = 'Queued';
                scheduledState.ScheduledScanLastErrorClass__c = 'None';
                scheduledState.ScheduledScanLastMessage__c = 'Synthetic scheduled state.';
                Database.update(scheduledState, AccessLevel.SYSTEM_MODE);

                saveRequest.put('defaultEvidenceLevel', 'Balanced');
                saveRequest.put('retentionCompletedScans', 3);
                SecurityObservatorySettingsService.AdminConfigurationView updatedOverride = SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(saveRequest)
                );
                System.assertEquals(true, updatedOverride.runtimeOverrideFound);
                System.assertEquals(
                    'Runtime override',
                    updatedOverride.configurationSource
                );
                System.assertEquals(
                    'Balanced',
                    updatedOverride.configuredExposureLevel
                );
                System.assertEquals(
                    'Balanced',
                    updatedOverride.effectiveExposureLevel
                );
                System.assertEquals(
                    3,
                    updatedOverride.configuredRetentionCompletedScans
                );
                System.assertEquals(
                    3,
                    updatedOverride.effectiveRetentionCompletedScans
                );
                System.assertEquals(
                    10,
                    updatedOverride.effectiveMaxRetentionCompletedScans
                );
                assertScheduledScanStatePreserved();

                saveRequest.put('active', false);
                SecurityObservatorySettingsService.AdminConfigurationView disabledOverride = SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(saveRequest)
                );
                System.assertEquals(
                    true,
                    disabledOverride.runtimeOverrideFound
                );
                System.assertEquals(false, disabledOverride.configuredIsActive);
                System.assertEquals(
                    'Custom Metadata baseline',
                    disabledOverride.configurationSource
                );
                System.assertEquals(
                    'TopIssues',
                    disabledOverride.effectiveExposureLevel
                );
                System.assertEquals(
                    1,
                    disabledOverride.effectiveRetentionCompletedScans
                );
                System.assertEquals(
                    10,
                    disabledOverride.effectiveMaxRetentionCompletedScans
                );
                System.assertEquals(
                    'Balanced',
                    disabledOverride.configuredExposureLevel
                );
                System.assertEquals(
                    3,
                    disabledOverride.configuredRetentionCompletedScans
                );
                System.assertEquals(false, disabledOverride.usingFallback);
                System.assertEquals(
                    false,
                    hasWarning(disabledOverride.warnings, 'inactive')
                );
                assertScheduledScanStatePreserved();

                SecurityObservatorySettingsService.EffectiveSettings restoredBaseline = SecurityObservatorySettingsService.getEffectiveSettings();
                System.assertEquals(
                    'TopIssues',
                    restoredBaseline.exposureLevel
                );
                System.assertEquals(
                    1,
                    restoredBaseline.retentionCompletedScans
                );
                System.assertEquals(
                    'Custom Metadata baseline',
                    restoredBaseline.configurationSource
                );

                saveRequest.put('active', true);
                SecurityObservatorySettingsService.AdminConfigurationView reappliedOverride = SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(saveRequest)
                );
                System.assertEquals(true, reappliedOverride.configuredIsActive);
                System.assertEquals(
                    'Balanced',
                    reappliedOverride.configuredExposureLevel
                );
                System.assertEquals(
                    'Balanced',
                    reappliedOverride.effectiveExposureLevel
                );
                System.assertEquals(
                    3,
                    reappliedOverride.configuredRetentionCompletedScans
                );
                System.assertEquals(
                    3,
                    reappliedOverride.effectiveRetentionCompletedScans
                );
                System.assertEquals(false, reappliedOverride.usingFallback);
                assertScheduledScanStatePreserved();

                Security_Observatory_Config__c balancedRuntimeOverride = [
                    SELECT Active__c, DefaultEvidenceLevel__c
                    FROM Security_Observatory_Config__c
                    WHERE Name = 'Default'
                    LIMIT 1
                ];
                System.assertEquals(true, balancedRuntimeOverride.Active__c);
                System.assertEquals(
                    'Balanced',
                    balancedRuntimeOverride.DefaultEvidenceLevel__c
                );

                saveRequest.put('defaultEvidenceLevel', 'Everything');
                SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(saveRequest)
                );
                SecurityObservatorySettingsService.resetEffectiveSettingsCache();
                SecurityObservatorySettingsService.AdminConfigurationView everythingReload = SecurityObservatoryController.getAdminConfiguration();

                System.assertEquals(
                    true,
                    everythingReload.runtimeOverrideFound
                );
                System.assertEquals(true, everythingReload.configuredIsActive);
                System.assertEquals(
                    'Everything',
                    everythingReload.configuredExposureLevel
                );
                System.assertEquals(
                    'Everything',
                    everythingReload.effectiveExposureLevel
                );
                System.assertEquals(
                    'Runtime override',
                    everythingReload.configurationSource
                );
                assertScheduledScanStatePreserved();
            }
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    @IsTest
    static void settingsManagerWithoutConfigWriteCrudGetsSanitisedDenial() {
        User managerUser = createSettingsPermissionFixtureUser(
            'setcrud',
            true,
            false,
            false,
            false
        );
        Boolean auraHandledExceptionThrown = false;
        Integer dmlStatementsBefore;
        Integer dmlStatementsAfter;

        System.runAs(managerUser) {
            System.assertEquals(
                true,
                FeatureManagement.checkPermission(
                    'Security_Observatory_Manage_Settings'
                )
            );
            Schema.DescribeSObjectResult configDescribe = Security_Observatory_Config__c.SObjectType.getDescribe();
            System.assertEquals(true, configDescribe.isAccessible());
            System.assertEquals(false, configDescribe.isCreateable());
            System.assertEquals(false, configDescribe.isUpdateable());
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_Observatory_Config__c]
            );

            dmlStatementsBefore = Limits.getDmlStatements();
            try {
                SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(validSaveRequestMap())
                );
                System.assert(false, 'Expected object CRUD denial.');
            } catch (AuraHandledException expectedException) {
                auraHandledExceptionThrown = true;
                System.assertNotEquals(null, expectedException);
            }
            dmlStatementsAfter = Limits.getDmlStatements();
        }

        System.assertEquals(true, auraHandledExceptionThrown);
        System.assertEquals(dmlStatementsBefore, dmlStatementsAfter);
        System.assertEquals(
            0,
            [SELECT COUNT() FROM Security_Observatory_Config__c]
        );
    }

    @IsTest
    static void settingsManagerWithoutPreserveBaselineFlsGetsSanitisedDenial() {
        User managerUser = createSettingsPermissionFixtureUser(
            'setfls',
            true,
            true,
            true,
            false
        );
        Boolean auraHandledExceptionThrown = false;
        Integer dmlStatementsBefore;
        Integer dmlStatementsAfter;

        System.runAs(managerUser) {
            System.assertEquals(
                true,
                FeatureManagement.checkPermission(
                    'Security_Observatory_Manage_Settings'
                )
            );
            Schema.DescribeSObjectResult configDescribe = Security_Observatory_Config__c.SObjectType.getDescribe();
            System.assertEquals(true, configDescribe.isAccessible());
            System.assertEquals(true, configDescribe.isCreateable());
            System.assertEquals(true, configDescribe.isUpdateable());
            assertRuntimeConfigFieldWriteAccessExceptPreserveBaseline();

            Schema.DescribeFieldResult preserveBaselineDescribe = Security_Observatory_Config__c.PreserveMonthlyBaseline__c.getDescribe();
            System.assertEquals(false, preserveBaselineDescribe.isAccessible());
            System.assertEquals(false, preserveBaselineDescribe.isCreateable());
            System.assertEquals(false, preserveBaselineDescribe.isUpdateable());
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_Observatory_Config__c]
            );

            dmlStatementsBefore = Limits.getDmlStatements();
            try {
                SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(validSaveRequestMap())
                );
                System.assert(false, 'Expected field-level access denial.');
            } catch (AuraHandledException expectedException) {
                auraHandledExceptionThrown = true;
                System.assertNotEquals(null, expectedException);
            }
            dmlStatementsAfter = Limits.getDmlStatements();
        }

        System.assertEquals(true, auraHandledExceptionThrown);
        System.assertEquals(dmlStatementsBefore, dmlStatementsAfter);
        System.assertEquals(
            0,
            [SELECT COUNT() FROM Security_Observatory_Config__c]
        );
    }

    @IsTest
    static void deactivateWithoutSavedRuntimeRecordIsRejectedWithoutInsert() {
        User managerUser = SecurityObservatoryTestAccess.createSettingsManagerUser(
            'setnone'
        );
        Map<String, Object> request = validSaveRequestMap();
        request.put('active', false);
        Boolean auraHandledExceptionThrown = false;
        Integer dmlStatementsBefore;
        Integer dmlStatementsAfter;

        System.runAs(managerUser) {
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_Observatory_Config__c]
            );
            dmlStatementsBefore = Limits.getDmlStatements();
            try {
                SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(request)
                );
                System.assert(
                    false,
                    'Expected deactivate-without-record rejection.'
                );
            } catch (AuraHandledException expectedException) {
                auraHandledExceptionThrown = true;
                System.assertNotEquals(null, expectedException);
            }
            dmlStatementsAfter = Limits.getDmlStatements();
        }

        System.assertEquals(true, auraHandledExceptionThrown);
        System.assertEquals(dmlStatementsBefore, dmlStatementsAfter);
        System.assertEquals(
            0,
            [SELECT COUNT() FROM Security_Observatory_Config__c]
        );
    }

    @IsTest
    static void duplicateDefaultRuntimeRecordsBlockSaveWithoutMutation() {
        User managerUser = SecurityObservatoryTestAccess.createSettingsManagerUser(
            'setdupe'
        );
        Boolean auraHandledExceptionThrown = false;
        Integer dmlStatementsBefore;
        Integer dmlStatementsAfter;

        System.runAs(managerUser) {
            List<Security_Observatory_Config__c> duplicateRecords = new List<Security_Observatory_Config__c>{
                buildRuntimeOverride(
                    true,
                    'Balanced',
                    'Weekly',
                    3,
                    10,
                    true,
                    false
                ),
                buildRuntimeOverride(
                    false,
                    'Everything',
                    'Manual',
                    1,
                    10,
                    false,
                    false
                )
            };
            Database.insert(duplicateRecords, AccessLevel.SYSTEM_MODE);

            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Observatory_Config__c
                    WHERE Name = 'Default'
                ]
            );
            dmlStatementsBefore = Limits.getDmlStatements();
            try {
                SecurityObservatoryController.saveAdminConfiguration(
                    JSON.serialize(validSaveRequestMap())
                );
                System.assert(false, 'Expected duplicate-record rejection.');
            } catch (AuraHandledException expectedException) {
                auraHandledExceptionThrown = true;
                System.assertNotEquals(null, expectedException);
            }
            dmlStatementsAfter = Limits.getDmlStatements();
        }

        System.assertEquals(true, auraHandledExceptionThrown);
        System.assertEquals(dmlStatementsBefore, dmlStatementsAfter);
        List<Security_Observatory_Config__c> unchangedRecords = queryRuntimeOverridesForDuplicateAssertion();
        System.assertEquals(2, unchangedRecords.size());
        System.assertEquals(
            'Balanced',
            unchangedRecords[0].DefaultEvidenceLevel__c
        );
        System.assertEquals(true, unchangedRecords[0].Active__c);
        System.assertEquals(
            'Weekly',
            unchangedRecords[0].IntendedScanCadence__c
        );
        System.assertEquals(3, unchangedRecords[0].RetentionCompletedScans__c);
        System.assertEquals(
            10,
            unchangedRecords[0].MaxRetentionCompletedScans__c
        );
        System.assertEquals(
            true,
            unchangedRecords[0].PreserveMonthlyBaseline__c
        );
        System.assertEquals(
            false,
            unchangedRecords[0].AllowEverythingInProduction__c
        );
        System.assertEquals(
            'Everything',
            unchangedRecords[1].DefaultEvidenceLevel__c
        );
        System.assertEquals(false, unchangedRecords[1].Active__c);
        System.assertEquals(
            'Manual',
            unchangedRecords[1].IntendedScanCadence__c
        );
        System.assertEquals(1, unchangedRecords[1].RetentionCompletedScans__c);
        System.assertEquals(
            10,
            unchangedRecords[1].MaxRetentionCompletedScans__c
        );
        System.assertEquals(
            false,
            unchangedRecords[1].PreserveMonthlyBaseline__c
        );
        System.assertEquals(
            false,
            unchangedRecords[1].AllowEverythingInProduction__c
        );
    }

    @IsTest
    static void getEffectiveSettingsCachesWithinTransactionAndSupportsReset() {
        CountingSettingsProvider countingProvider = new CountingSettingsProvider(
            buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
            SANDBOX
        );
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

        try {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = countingProvider;

            SecurityObservatorySettingsService.EffectiveSettings firstResult = SecurityObservatorySettingsService.getEffectiveSettings();
            SecurityObservatorySettingsService.EffectiveSettings secondResult = SecurityObservatorySettingsService.getEffectiveSettings();

            System.assertEquals('TopIssues', firstResult.exposureLevel);
            System.assertEquals('TopIssues', secondResult.exposureLevel);
            System.assertEquals(1, countingProvider.runtimeOverrideCallCount);
            System.assertEquals(
                1,
                countingProvider.defaultSettingForAdminViewCallCount
            );

            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.getEffectiveSettings();

            System.assertEquals(2, countingProvider.runtimeOverrideCallCount);
            System.assertEquals(
                2,
                countingProvider.defaultSettingForAdminViewCallCount
            );
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    @IsTest
    static void getEffectiveSettingsRefreshesWhenProviderChanges() {
        CountingSettingsProvider firstProvider = new CountingSettingsProvider(
            buildSetting(3, 3, true, 'Monthly', 'TopIssues', false, true),
            SANDBOX
        );
        CountingSettingsProvider secondProvider = new CountingSettingsProvider(
            buildSetting(3, 3, false, 'Weekly', 'Balanced', false, true),
            DEVELOPER_EDITION
        );
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

        try {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = firstProvider;
            SecurityObservatorySettingsService.EffectiveSettings firstResult = SecurityObservatorySettingsService.getEffectiveSettings();

            SecurityObservatorySettingsService.provider = secondProvider;
            SecurityObservatorySettingsService.EffectiveSettings secondResult = SecurityObservatorySettingsService.getEffectiveSettings();

            System.assertEquals('TopIssues', firstResult.exposureLevel);
            System.assertEquals('Balanced', secondResult.exposureLevel);
            System.assertEquals(
                'DeveloperEdition',
                secondResult.orgClassification
            );
            System.assertEquals(false, secondResult.isProduction);
            System.assertEquals(1, firstProvider.runtimeOverrideCallCount);
            System.assertEquals(1, secondProvider.runtimeOverrideCallCount);
            System.assertEquals(
                1,
                firstProvider.defaultSettingForAdminViewCallCount
            );
            System.assertEquals(
                1,
                secondProvider.defaultSettingForAdminViewCallCount
            );
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    @IsTest
    static void getAdminConfigurationViewShowsConfiguredAndEffectiveSafeValues() {
        SecurityObservatorySettingsService.AdminConfigurationView result = runConfigurationWithProvider(
            new StubSettingsProvider(
                buildSetting(12, 3, null, 'Nightly', 'Everything', true, true),
                PRODUCTION
            )
        );

        System.assertEquals(true, result.defaultRecordFound);
        System.assertEquals('Production', result.orgClassification);
        System.assertEquals(true, result.isProduction);
        System.assertEquals(false, result.runtimeOverrideFound);
        System.assertEquals(
            'Custom Metadata baseline',
            result.configurationSource
        );
        System.assertEquals(true, result.usingFallback);
        System.assertEquals(12, result.configuredRetentionCompletedScans);
        System.assertEquals(3, result.configuredMaxRetentionCompletedScans);
        System.assertEquals(3, result.effectiveRetentionCompletedScans);
        System.assertEquals(10, result.effectiveMaxRetentionCompletedScans);
        System.assertEquals('Nightly', result.configuredScanCadence);
        System.assertEquals('Monthly', result.effectiveScanCadence);
        System.assertEquals('Everything', result.configuredExposureLevel);
        System.assertEquals('Everything', result.effectiveExposureLevel);
        System.assertEquals(false, result.configuredPreserveMonthlyBaseline);
        System.assertEquals(false, result.effectivePreserveMonthlyBaseline);
        System.assertEquals(true, result.configuredAllowEverythingInProduction);
        System.assertEquals(true, result.effectiveAllowEverythingInProduction);
        System.assertEquals(true, result.warnExposureEverything);
        System.assertEquals(true, result.warnAllowEverythingInProduction);
        System.assertEquals(true, result.warnRetentionAboveMax);
        System.assert(result.setupEditPath.contains('Save settings'));
        System.assert(!result.setupEditPath.contains('Custom Metadata Types'));
        System.assert(!result.setupEditPath.contains('Manage Records'));
        System.assert(result.warnings.size() > 0);
    }

    @IsTest
    static void getAdminConfigurationViewHandlesMetadataReadFailureSafely() {
        SecurityObservatorySettingsService.AdminConfigurationView result = runConfigurationWithProvider(
            new ThrowingSettingsProvider(PRODUCTION)
        );

        System.assertEquals(false, result.defaultRecordFound);
        System.assertEquals(false, result.configuredRecordFound);
        System.assertEquals(true, result.usingFallback);
        System.assertEquals(true, result.isProduction);
        System.assertEquals('Production', result.orgClassification);
        System.assertEquals(null, result.configuredIsActive);
        System.assertEquals(null, result.configuredExposureLevel);
        System.assertEquals(null, result.configuredScanCadence);
        System.assertEquals(null, result.configuredRetentionCompletedScans);
        System.assertEquals(null, result.configuredMaxRetentionCompletedScans);
        System.assertEquals(null, result.configuredPreserveMonthlyBaseline);
        System.assertEquals(null, result.configuredAllowEverythingInProduction);
        System.assertEquals(true, result.effectiveIsActive);
        System.assertEquals('TopIssues', result.effectiveExposureLevel);
        System.assertEquals('Monthly', result.effectiveScanCadence);
        System.assertEquals(3, result.effectiveRetentionCompletedScans);
        System.assertEquals(10, result.effectiveMaxRetentionCompletedScans);
        System.assertEquals(false, result.warnExposureEverything);
        System.assertEquals(false, result.warnAllowEverythingInProduction);
        System.assertEquals(false, result.warnRetentionAboveMax);
        System.assert(result.setupEditPath.contains('Save settings'));
        System.assert(!result.setupEditPath.contains('Custom Metadata Types'));
        System.assert(!result.setupEditPath.contains('Manage Records'));
        System.assert(
            hasWarning(result.warnings, 'metadata could not be read')
        );
    }

    @IsTest
    static void effectiveAndAdminDtosExposeSanitisedClassification() {
        assertDtoClassification(PRODUCTION, 'Production', true);
        assertDtoClassification(SANDBOX, 'Sandbox', false);
        assertDtoClassification(DEVELOPER_EDITION, 'DeveloperEdition', false);
        assertDtoClassification(UNKNOWN, 'Unknown', false);
    }

    @IsTest
    static void legacyBooleanProviderBridgeRemainsDeterministic() {
        SecurityObservatorySettingsService.EffectiveSettings productionResult = runWithProvider(
            new LegacyBooleanSettingsProvider(true)
        );
        SecurityObservatorySettingsService.EffectiveSettings sandboxResult = runWithProvider(
            new LegacyBooleanSettingsProvider(false)
        );

        System.assertEquals('Production', productionResult.orgClassification);
        System.assertEquals(true, productionResult.isProduction);
        System.assertEquals('Sandbox', sandboxResult.orgClassification);
        System.assertEquals(false, sandboxResult.isProduction);
    }

    @IsTest
    static void productionEverythingSaveRequiresBothProtections() {
        User managerUser = SecurityObservatoryTestAccess.createSettingsManagerUser(
            'setprod'
        );

        System.assertEquals(
            true,
            saveIsRejected(managerUser, PRODUCTION, 'Everything', false, true)
        );
        System.assertEquals(
            true,
            saveIsRejected(managerUser, PRODUCTION, 'Everything', true, false)
        );

        SecurityObservatorySettingsService.AdminConfigurationView result = saveWithClassification(
            managerUser,
            PRODUCTION,
            'Everything',
            true,
            true
        );

        System.assertEquals('Production', result.orgClassification);
        System.assertEquals(true, result.isProduction);
        System.assertEquals('Everything', result.configuredExposureLevel);
        System.assertEquals('Everything', result.effectiveExposureLevel);
        System.assertEquals(true, result.configuredAllowEverythingInProduction);
    }

    @IsTest
    static void nonProductionEverythingSaveNeedsNoProductionConfirmation() {
        User managerUser = SecurityObservatoryTestAccess.createSettingsManagerUser(
            'setnonp'
        );

        SecurityObservatorySettingsService.AdminConfigurationView sandboxResult = saveWithClassification(
            managerUser,
            SANDBOX,
            'Everything',
            false,
            false
        );
        System.assertEquals('Sandbox', sandboxResult.orgClassification);
        System.assertEquals(false, sandboxResult.isProduction);
        System.assertEquals('Everything', sandboxResult.effectiveExposureLevel);

        SecurityObservatorySettingsService.AdminConfigurationView developerResult = saveWithClassification(
            managerUser,
            DEVELOPER_EDITION,
            'Everything',
            false,
            false
        );
        System.assertEquals(
            'DeveloperEdition',
            developerResult.orgClassification
        );
        System.assertEquals(false, developerResult.isProduction);
        System.assertEquals(
            'Everything',
            developerResult.effectiveExposureLevel
        );
    }

    @IsTest
    static void unknownClassificationBlocksOnlyEverything() {
        SecurityObservatorySettingsService.EffectiveSettings effectiveResult = runWithProvider(
            new StubSettingsProvider(
                buildSetting(3, 3, true, 'Monthly', 'Everything', true, true),
                UNKNOWN
            )
        );
        System.assertEquals('Unknown', effectiveResult.orgClassification);
        System.assertEquals(false, effectiveResult.isProduction);
        System.assertEquals('TopIssues', effectiveResult.exposureLevel);
        System.assertEquals(true, effectiveResult.usingFallback);
        System.assert(
            hasWarning(
                effectiveResult,
                'org classification could not be confirmed'
            )
        );

        User managerUser = SecurityObservatoryTestAccess.createSettingsManagerUser(
            'setunk'
        );
        System.assertEquals(
            true,
            saveIsRejected(managerUser, UNKNOWN, 'Everything', true, true)
        );

        SecurityObservatorySettingsService.AdminConfigurationView topIssuesResult = saveWithClassification(
            managerUser,
            UNKNOWN,
            'TopIssues',
            false,
            false
        );
        System.assertEquals('Unknown', topIssuesResult.orgClassification);
        System.assertEquals(false, topIssuesResult.isProduction);
        System.assertEquals(
            'TopIssues',
            topIssuesResult.effectiveExposureLevel
        );

        SecurityObservatorySettingsService.AdminConfigurationView balancedResult = saveWithClassification(
            managerUser,
            UNKNOWN,
            'Balanced',
            false,
            false
        );
        System.assertEquals('Unknown', balancedResult.orgClassification);
        System.assertEquals(false, balancedResult.isProduction);
        System.assertEquals('Balanced', balancedResult.effectiveExposureLevel);
    }

    @IsTest
    static void saveValidationRejectsMalformedAndUnsupportedRequests() {
        System.assertEquals(true, rawSaveIsRejected(null));
        System.assertEquals(true, rawSaveIsRejected('{invalid json'));
        System.assertEquals(true, rawSaveIsRejected('null'));

        Map<String, Object> request = validSaveRequestMap();
        request.put('unsupportedField', 'reject');
        System.assertEquals(true, rawSaveIsRejected(JSON.serialize(request)));

        request = validSaveRequestMap();
        request.put('recordName', 'Other');
        System.assertEquals(true, rawSaveIsRejected(JSON.serialize(request)));

        request = validSaveRequestMap();
        request.put('recordName', '   ');
        System.assertEquals(true, rawSaveIsRejected(JSON.serialize(request)));

        request = validSaveRequestMap();
        request.put('defaultEvidenceLevel', 'Unbounded');
        System.assertEquals(true, rawSaveIsRejected(JSON.serialize(request)));

        request = validSaveRequestMap();
        request.put('active', 'true');
        System.assertEquals(true, rawSaveIsRejected(JSON.serialize(request)));

        request = validSaveRequestMap();
        request.put('retentionCompletedScans', 'three');
        System.assertEquals(true, rawSaveIsRejected(JSON.serialize(request)));

        request = validSaveRequestMap();
        request.put('retentionCompletedScans', 3.5);
        System.assertEquals(true, rawSaveIsRejected(JSON.serialize(request)));

        for (Object invalidRetention : new List<Object>{ null, 0, 11 }) {
            request = validSaveRequestMap();
            request.put('retentionCompletedScans', invalidRetention);
            System.assertEquals(
                true,
                rawSaveIsRejected(JSON.serialize(request))
            );
        }

        for (Object invalidMaximum : new List<Object>{ null, 0, 11 }) {
            request = validSaveRequestMap();
            request.put('maxRetentionCompletedScans', invalidMaximum);
            System.assertEquals(
                true,
                rawSaveIsRejected(JSON.serialize(request))
            );
        }
    }

    @IsTest
    static void saveAcceptsEveryAdministratorRetentionValue() {
        User managerUser = SecurityObservatoryTestAccess.createSettingsManagerUser(
            'setret'
        );

        for (
            Integer retentionMaximum = 1;
            retentionMaximum <= 10;
            retentionMaximum++
        ) {
            SecurityObservatorySettingsService.AdminConfigurationView result = saveRetentionWithClassification(
                managerUser,
                SANDBOX,
                retentionMaximum,
                3
            );

            System.assertEquals(
                retentionMaximum,
                result.configuredRetentionCompletedScans
            );
            System.assertEquals(
                retentionMaximum,
                result.effectiveRetentionCompletedScans
            );
            System.assertEquals(
                10,
                result.configuredMaxRetentionCompletedScans
            );
            System.assertEquals(10, result.effectiveMaxRetentionCompletedScans);
        }
    }

    private class StubSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        private Security_Observatory_Setting__mdt settingRecord;
        private SecurityOrgClassificationService.OrgClassification orgClassification;
        private Security_Observatory_Config__c runtimeOverride;

        StubSettingsProvider(
            Security_Observatory_Setting__mdt settingRecord,
            SecurityOrgClassificationService.OrgClassification orgClassification
        ) {
            this(settingRecord, orgClassification, null);
        }

        StubSettingsProvider(
            Security_Observatory_Setting__mdt settingRecord,
            SecurityOrgClassificationService.OrgClassification orgClassification,
            Security_Observatory_Config__c runtimeOverride
        ) {
            this.settingRecord = settingRecord;
            this.orgClassification = orgClassification;
            this.runtimeOverride = runtimeOverride;
        }

        protected override Security_Observatory_Config__c getDefaultRuntimeOverride() {
            return runtimeOverride;
        }

        protected override Security_Observatory_Setting__mdt getDefaultActiveSetting() {
            return settingRecord;
        }

        protected override Security_Observatory_Setting__mdt getDefaultSetting() {
            return settingRecord;
        }

        protected override Security_Observatory_Setting__mdt getDefaultSettingForAdminView() {
            return settingRecord;
        }

        protected override SecurityOrgClassificationService.OrgClassification getOrgClassification() {
            return orgClassification;
        }
    }

    private class CountingSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        private Security_Observatory_Setting__mdt settingRecord;
        private SecurityOrgClassificationService.OrgClassification orgClassification;
        private Integer runtimeOverrideCallCount = 0;
        private Integer defaultSettingForAdminViewCallCount = 0;

        CountingSettingsProvider(
            Security_Observatory_Setting__mdt settingRecord,
            SecurityOrgClassificationService.OrgClassification orgClassification
        ) {
            this.settingRecord = settingRecord;
            this.orgClassification = orgClassification;
        }

        protected override Security_Observatory_Config__c getDefaultRuntimeOverride() {
            runtimeOverrideCallCount++;
            return null;
        }

        protected override Security_Observatory_Setting__mdt getDefaultActiveSetting() {
            return settingRecord;
        }

        protected override Security_Observatory_Setting__mdt getDefaultSetting() {
            return settingRecord;
        }

        protected override Security_Observatory_Setting__mdt getDefaultSettingForAdminView() {
            defaultSettingForAdminViewCallCount++;
            return settingRecord;
        }

        protected override SecurityOrgClassificationService.OrgClassification getOrgClassification() {
            return orgClassification;
        }
    }

    private class ThrowingSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        private SecurityOrgClassificationService.OrgClassification orgClassification;

        ThrowingSettingsProvider(
            SecurityOrgClassificationService.OrgClassification orgClassification
        ) {
            this.orgClassification = orgClassification;
        }

        protected override Security_Observatory_Config__c getDefaultRuntimeOverride() {
            return null;
        }

        protected override Security_Observatory_Setting__mdt getDefaultSetting() {
            throw new SecurityObservatorySettingsServiceTestException(
                'metadata unavailable'
            );
        }

        protected override Security_Observatory_Setting__mdt getDefaultSettingForAdminView() {
            throw new SecurityObservatorySettingsServiceTestException(
                'metadata unavailable'
            );
        }

        protected override SecurityOrgClassificationService.OrgClassification getOrgClassification() {
            return orgClassification;
        }
    }

    private class RuntimeThrowingSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        private Security_Observatory_Setting__mdt settingRecord;
        private SecurityOrgClassificationService.OrgClassification orgClassification;

        RuntimeThrowingSettingsProvider(
            Security_Observatory_Setting__mdt settingRecord,
            SecurityOrgClassificationService.OrgClassification orgClassification
        ) {
            this.settingRecord = settingRecord;
            this.orgClassification = orgClassification;
        }

        protected override Security_Observatory_Config__c getDefaultRuntimeOverride() {
            throw new SecurityObservatorySettingsServiceTestException(
                'runtime override unavailable'
            );
        }

        protected override Security_Observatory_Setting__mdt getDefaultSettingForAdminView() {
            return settingRecord;
        }

        protected override SecurityOrgClassificationService.OrgClassification getOrgClassification() {
            return orgClassification;
        }
    }

    private class ClassificationOnlySettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        private SecurityOrgClassificationService.OrgClassification orgClassification;

        ClassificationOnlySettingsProvider(
            SecurityOrgClassificationService.OrgClassification orgClassification
        ) {
            this.orgClassification = orgClassification;
        }

        protected override SecurityOrgClassificationService.OrgClassification getOrgClassification() {
            return orgClassification;
        }
    }

    private class LegacyBooleanSettingsProvider extends SecurityObservatorySettingsService.SettingsProvider {
        private Boolean production;

        LegacyBooleanSettingsProvider(Boolean production) {
            this.production = production;
        }

        protected override Security_Observatory_Config__c getDefaultRuntimeOverride() {
            return null;
        }

        protected override Security_Observatory_Setting__mdt getDefaultSettingForAdminView() {
            return buildSetting(
                3,
                3,
                true,
                'Monthly',
                'TopIssues',
                false,
                true
            );
        }

        protected override Boolean isProduction() {
            return production;
        }
    }

    private class SecurityObservatorySettingsServiceTestException extends Exception {
    }

    private static void assertRetentionDefault(
        SecurityOrgClassificationService.OrgClassification orgClassification,
        Integer expectedRetention
    ) {
        Security_Observatory_Setting__mdt blankRetentionSetting = buildSetting(
            null,
            10,
            true,
            'Monthly',
            'TopIssues',
            false,
            true
        );
        SecurityObservatorySettingsService.EffectiveSettings result = runWithProvider(
            new StubSettingsProvider(blankRetentionSetting, orgClassification)
        );
        SecurityObservatorySettingsService.AdminConfigurationView adminResult = runConfigurationWithProvider(
            new StubSettingsProvider(blankRetentionSetting, orgClassification)
        );

        System.assertEquals(expectedRetention, result.retentionCompletedScans);
        System.assertEquals(10, result.maxRetentionCompletedScans);
        System.assertEquals(false, result.usingFallback);
        System.assertEquals(
            null,
            adminResult.configuredRetentionCompletedScans
        );
        System.assertEquals(
            expectedRetention,
            adminResult.effectiveRetentionCompletedScans
        );
        System.assertEquals(
            10,
            adminResult.configuredMaxRetentionCompletedScans
        );
        System.assertEquals(
            10,
            adminResult.effectiveMaxRetentionCompletedScans
        );
        System.assertEquals(false, adminResult.usingFallback);
        System.assertEquals(
            false,
            hasWarning(
                adminResult.warnings,
                'Recent completed scans to keep was blank'
            )
        );
    }

    private static void assertRuntimeConfigFieldWriteAccess() {
        List<Schema.SObjectField> requiredFields = new List<Schema.SObjectField>{
            Security_Observatory_Config__c.Active__c,
            Security_Observatory_Config__c.AllowEverythingInProduction__c,
            Security_Observatory_Config__c.DefaultEvidenceLevel__c,
            Security_Observatory_Config__c.IntendedScanCadence__c,
            Security_Observatory_Config__c.MaxRetentionCompletedScans__c,
            Security_Observatory_Config__c.PreserveMonthlyBaseline__c,
            Security_Observatory_Config__c.RetentionCompletedScans__c
        };

        System.assertEquals(7, requiredFields.size());
        for (Schema.SObjectField requiredField : requiredFields) {
            Schema.DescribeFieldResult fieldDescribe = requiredField.getDescribe();
            String fieldName = fieldDescribe.getName();
            System.assertEquals(
                true,
                fieldDescribe.isAccessible(),
                fieldName + ' must be readable'
            );
            System.assertEquals(
                true,
                fieldDescribe.isCreateable(),
                fieldName + ' must be createable'
            );
            System.assertEquals(
                true,
                fieldDescribe.isUpdateable(),
                fieldName + ' must be updateable'
            );
        }
    }

    private static void assertRuntimeConfigFieldWriteAccessExceptPreserveBaseline() {
        List<Schema.SObjectField> permittedFields = new List<Schema.SObjectField>{
            Security_Observatory_Config__c.Active__c,
            Security_Observatory_Config__c.AllowEverythingInProduction__c,
            Security_Observatory_Config__c.DefaultEvidenceLevel__c,
            Security_Observatory_Config__c.IntendedScanCadence__c,
            Security_Observatory_Config__c.MaxRetentionCompletedScans__c,
            Security_Observatory_Config__c.RetentionCompletedScans__c
        };

        System.assertEquals(6, permittedFields.size());
        for (Schema.SObjectField permittedField : permittedFields) {
            Schema.DescribeFieldResult fieldDescribe = permittedField.getDescribe();
            String fieldName = fieldDescribe.getName();
            System.assertEquals(
                true,
                fieldDescribe.isAccessible(),
                fieldName + ' must be readable'
            );
            System.assertEquals(
                true,
                fieldDescribe.isCreateable(),
                fieldName + ' must be createable'
            );
            System.assertEquals(
                true,
                fieldDescribe.isUpdateable(),
                fieldName + ' must be updateable'
            );
        }
    }

    private static User createSettingsPermissionFixtureUser(
        String aliasSeed,
        Boolean permissionsRead,
        Boolean permissionsCreate,
        Boolean permissionsEdit,
        Boolean includePreserveMonthlyBaseline
    ) {
        User userRecord = SecurityObservatoryTestAccess.createStandardUser(
            aliasSeed
        );
        String uniqueToken = String.valueOf(
            Math.abs(Crypto.getRandomInteger())
        );
        PermissionSet fixturePermissionSet = new PermissionSet(
            Name = 'SO_Settings_Test_' + uniqueToken,
            Label = 'SO Settings Test ' + uniqueToken
        );
        String configObjectApiName = Security_Observatory_Config__c.SObjectType.getDescribe()
            .getName();

        System.runAs(new User(Id = UserInfo.getUserId())) {
            insert fixturePermissionSet;
            CustomPermission settingsPermission = [
                SELECT Id
                FROM CustomPermission
                WHERE DeveloperName = 'Security_Observatory_Manage_Settings'
                LIMIT 1
            ];
            insert new SetupEntityAccess(
                ParentId = fixturePermissionSet.Id,
                SetupEntityId = settingsPermission.Id
            );
            insert new ObjectPermissions(
                ParentId = fixturePermissionSet.Id,
                SObjectType = configObjectApiName,
                PermissionsRead = permissionsRead,
                PermissionsCreate = permissionsCreate,
                PermissionsEdit = permissionsEdit,
                PermissionsDelete = false,
                PermissionsViewAllRecords = false,
                PermissionsModifyAllRecords = false
            );

            if (permissionsEdit == true) {
                List<Schema.SObjectField> editableNonRequiredFields = new List<Schema.SObjectField>{
                    Security_Observatory_Config__c.Active__c,
                    Security_Observatory_Config__c.AllowEverythingInProduction__c
                };
                if (includePreserveMonthlyBaseline == true) {
                    editableNonRequiredFields.add(
                        Security_Observatory_Config__c.PreserveMonthlyBaseline__c
                    );
                }

                List<FieldPermissions> fieldPermissionRecords = new List<FieldPermissions>();
                for (Schema.SObjectField fieldToken : editableNonRequiredFields) {
                    fieldPermissionRecords.add(
                        new FieldPermissions(
                            ParentId = fixturePermissionSet.Id,
                            SObjectType = configObjectApiName,
                            Field = configObjectApiName +
                                '.' +
                                fieldToken.getDescribe().getName(),
                            PermissionsRead = true,
                            PermissionsEdit = true
                        )
                    );
                }
                insert fieldPermissionRecords;
            }

            insert new PermissionSetAssignment(
                AssigneeId = userRecord.Id,
                PermissionSetId = fixturePermissionSet.Id
            );
        }

        return userRecord;
    }

    private static List<Security_Observatory_Config__c> queryRuntimeOverridesForDuplicateAssertion() {
        List<Schema.SObjectField> fieldTokens = new List<Schema.SObjectField>{
            Security_Observatory_Config__c.Active__c,
            Security_Observatory_Config__c.DefaultEvidenceLevel__c,
            Security_Observatory_Config__c.IntendedScanCadence__c,
            Security_Observatory_Config__c.RetentionCompletedScans__c,
            Security_Observatory_Config__c.MaxRetentionCompletedScans__c,
            Security_Observatory_Config__c.PreserveMonthlyBaseline__c,
            Security_Observatory_Config__c.AllowEverythingInProduction__c
        };
        List<String> fieldApiNames = new List<String>();
        for (Schema.SObjectField fieldToken : fieldTokens) {
            fieldApiNames.add(fieldToken.getDescribe().getName());
        }

        String objectApiName = Security_Observatory_Config__c.SObjectType.getDescribe()
            .getName();
        String evidenceFieldApiName = Security_Observatory_Config__c.DefaultEvidenceLevel__c.getDescribe()
            .getName();
        String queryText =
            'SELECT ' +
            String.join(fieldApiNames, ', ') +
            ' FROM ' +
            objectApiName +
            ' WHERE Name = :defaultRecordName ORDER BY ' +
            evidenceFieldApiName;
        return (List<Security_Observatory_Config__c>) Database.queryWithBinds(
            queryText,
            new Map<String, Object>{ 'defaultRecordName' => 'Default' },
            AccessLevel.SYSTEM_MODE
        );
    }

    private static User createStandaloneAdminUser(String aliasSeed) {
        List<Profile> eligibleProfiles = [
            SELECT
                Id,
                Name,
                UserType,
                UserLicenseId,
                PermissionsModifyAllData,
                PermissionsViewAllData
            FROM Profile
            WHERE
                UserType = 'Standard'
                AND Name != 'System Administrator'
                AND PermissionsModifyAllData = FALSE
                AND PermissionsViewAllData = FALSE
                AND UserLicense.LicenseDefinitionKey = 'SFDC'
                AND UserLicense.Status = 'Active'
            ORDER BY Name ASC, Id ASC
            LIMIT 10
        ];
        System.assert(
            !eligibleProfiles.isEmpty(),
            'Security Observatory settings tests require an active non-System-Administrator Salesforce profile without Modify All Data or View All Data.'
        );

        String uniqueToken = String.valueOf(
            Math.abs(Crypto.getRandomInteger())
        );
        String aliasBase = aliasSeed + uniqueToken;
        String alias = aliasBase.substring(0, Math.min(8, aliasBase.length()));
        User adminUser = new User(
            Alias = alias,
            Email = alias + '+' + uniqueToken + '@example.test',
            EmailEncodingKey = 'UTF-8',
            LastName = 'Observatory ' + uniqueToken,
            LanguageLocaleKey = 'en_US',
            LocaleSidKey = 'en_GB',
            ProfileId = eligibleProfiles[0].Id,
            TimeZoneSidKey = 'Europe/London',
            Username = alias + '.' + uniqueToken + '@example.test'
        );

        System.runAs(new User(Id = UserInfo.getUserId())) {
            Database.insert(adminUser, AccessLevel.SYSTEM_MODE);
            PermissionSet adminPermissionSet = [
                SELECT Id
                FROM PermissionSet
                WHERE Name = 'Security_Observatory_Admin'
                LIMIT 1
            ];
            insert new PermissionSetAssignment(
                AssigneeId = adminUser.Id,
                PermissionSetId = adminPermissionSet.Id
            );
        }

        return adminUser;
    }

    private static void assertDtoClassification(
        SecurityOrgClassificationService.OrgClassification orgClassification,
        String expectedClassification,
        Boolean expectedIsProduction
    ) {
        Security_Observatory_Setting__mdt settingRecord = buildSetting(
            3,
            3,
            true,
            'Monthly',
            'TopIssues',
            false,
            true
        );
        SecurityObservatorySettingsService.EffectiveSettings effectiveResult = runWithProvider(
            new StubSettingsProvider(settingRecord, orgClassification)
        );
        SecurityObservatorySettingsService.AdminConfigurationView adminResult = runConfigurationWithProvider(
            new StubSettingsProvider(settingRecord, orgClassification)
        );

        System.assertEquals(
            expectedClassification,
            effectiveResult.orgClassification
        );
        System.assertEquals(expectedIsProduction, effectiveResult.isProduction);
        System.assertEquals(
            expectedClassification,
            adminResult.orgClassification
        );
        System.assertEquals(expectedIsProduction, adminResult.isProduction);
    }

    private static SecurityObservatorySettingsService.AdminConfigurationView saveWithClassification(
        User managerUser,
        SecurityOrgClassificationService.OrgClassification orgClassification,
        String evidenceLevel,
        Boolean allowEverythingInProduction,
        Boolean confirmProductionEverything
    ) {
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
        SecurityObservatorySettingsService.AdminConfigurationView result;

        try {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = new ClassificationOnlySettingsProvider(
                orgClassification
            );
            System.runAs(managerUser) {
                result = SecurityObservatorySettingsService.saveDefaultRuntimeOverride(
                    buildSaveRequest(
                        evidenceLevel,
                        allowEverythingInProduction,
                        confirmProductionEverything
                    )
                );
            }
            return result;
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    private static SecurityObservatorySettingsService.AdminConfigurationView saveRetentionWithClassification(
        User managerUser,
        SecurityOrgClassificationService.OrgClassification orgClassification,
        Integer retentionCompletedScans,
        Integer compatibilityMaximum
    ) {
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;
        SecurityObservatorySettingsService.AdminConfigurationView result;
        Map<String, Object> request = validSaveRequestMap();
        request.put('retentionCompletedScans', retentionCompletedScans);
        request.put('maxRetentionCompletedScans', compatibilityMaximum);

        try {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = new ClassificationOnlySettingsProvider(
                orgClassification
            );
            System.runAs(managerUser) {
                result = SecurityObservatorySettingsService.saveDefaultRuntimeOverride(
                    JSON.serialize(request)
                );
            }
            return result;
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    private static Boolean saveIsRejected(
        User managerUser,
        SecurityOrgClassificationService.OrgClassification orgClassification,
        String evidenceLevel,
        Boolean allowEverythingInProduction,
        Boolean confirmProductionEverything
    ) {
        try {
            saveWithClassification(
                managerUser,
                orgClassification,
                evidenceLevel,
                allowEverythingInProduction,
                confirmProductionEverything
            );
            return false;
        } catch (AuraHandledException expectedException) {
            return true;
        }
    }

    private static Boolean rawSaveIsRejected(String requestJson) {
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

        try {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = new ClassificationOnlySettingsProvider(
                SANDBOX
            );
            SecurityObservatorySettingsService.saveDefaultRuntimeOverride(
                requestJson
            );
            return false;
        } catch (AuraHandledException expectedException) {
            return true;
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    private static String buildSaveRequest(
        String evidenceLevel,
        Boolean allowEverythingInProduction,
        Boolean confirmProductionEverything
    ) {
        Map<String, Object> request = validSaveRequestMap();
        request.put('defaultEvidenceLevel', evidenceLevel);
        request.put('allowEverythingInProduction', allowEverythingInProduction);
        request.put('confirmProductionEverything', confirmProductionEverything);
        return JSON.serialize(request);
    }

    private static Map<String, Object> validSaveRequestMap() {
        return new Map<String, Object>{
            'recordName' => 'Default',
            'active' => true,
            'defaultEvidenceLevel' => 'TopIssues',
            'intendedScanCadence' => 'Monthly',
            'retentionCompletedScans' => 3,
            'maxRetentionCompletedScans' => 3,
            'preserveMonthlyBaseline' => true,
            'allowEverythingInProduction' => false,
            'confirmProductionEverything' => false
        };
    }

    private static SecurityObservatorySettingsService.EffectiveSettings runWithProvider(
        SecurityObservatorySettingsService.SettingsProvider stubProvider
    ) {
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

        try {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = stubProvider;
            return SecurityObservatorySettingsService.getEffectiveSettings();
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    private static SecurityObservatorySettingsService.AdminConfigurationView runConfigurationWithProvider(
        SecurityObservatorySettingsService.SettingsProvider stubProvider
    ) {
        SecurityObservatorySettingsService.SettingsProvider originalProvider = SecurityObservatorySettingsService.provider;

        try {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = stubProvider;
            return SecurityObservatorySettingsService.getAdminConfigurationView();
        } finally {
            SecurityObservatorySettingsService.resetEffectiveSettingsCache();
            SecurityObservatorySettingsService.provider = originalProvider;
        }
    }

    private static Security_Observatory_Setting__mdt buildSetting(
        Decimal retentionCompletedScans,
        Decimal maxRetentionCompletedScans,
        Boolean preserveMonthlyBaseline,
        String scanCadence,
        String exposureLevel,
        Boolean allowEverythingInProduction,
        Boolean isActive
    ) {
        Security_Observatory_Setting__mdt settingRecord = new Security_Observatory_Setting__mdt();
        settingRecord.RetentionCompletedScans__c = retentionCompletedScans;
        settingRecord.MaxRetentionCompletedScans__c = maxRetentionCompletedScans;
        settingRecord.PreserveMonthlyBaseline__c = preserveMonthlyBaseline;
        settingRecord.ScanCadence__c = scanCadence;
        settingRecord.ExposureLevel__c = exposureLevel;
        settingRecord.AllowEverythingInProduction__c = allowEverythingInProduction;
        settingRecord.IsActive__c = isActive;
        return settingRecord;
    }

    private static Security_Observatory_Config__c buildRuntimeOverride(
        Boolean active,
        String evidenceLevel,
        String scanCadence,
        Integer retentionCompletedScans,
        Integer maxRetentionCompletedScans,
        Boolean preserveMonthlyBaseline,
        Boolean allowEverythingInProduction
    ) {
        Security_Observatory_Config__c runtimeOverride = new Security_Observatory_Config__c();
        runtimeOverride.Name = 'Default';
        runtimeOverride.Active__c = active;
        runtimeOverride.DefaultEvidenceLevel__c = evidenceLevel;
        runtimeOverride.IntendedScanCadence__c = scanCadence;
        runtimeOverride.RetentionCompletedScans__c = retentionCompletedScans;
        runtimeOverride.MaxRetentionCompletedScans__c = maxRetentionCompletedScans;
        runtimeOverride.PreserveMonthlyBaseline__c = preserveMonthlyBaseline;
        runtimeOverride.AllowEverythingInProduction__c = allowEverythingInProduction;
        return runtimeOverride;
    }

    private static void assertScheduledScanStatePreserved() {
        Security_Observatory_Config__c scheduledState = [
            SELECT
                ScheduledScansEnabled__c,
                ScheduledScanFrequency__c,
                ScheduledScanLastRunAt__c,
                ScheduledScanLastOutcome__c,
                ScheduledScanLastErrorClass__c,
                ScheduledScanLastMessage__c
            FROM Security_Observatory_Config__c
            WHERE Name = 'Default'
            LIMIT 1
        ];

        System.assertEquals(true, scheduledState.ScheduledScansEnabled__c);
        System.assertEquals('Weekly', scheduledState.ScheduledScanFrequency__c);
        System.assertEquals(
            Datetime.newInstanceGMT(2026, 1, 2, 3, 4, 5),
            scheduledState.ScheduledScanLastRunAt__c
        );
        System.assertEquals(
            'Queued',
            scheduledState.ScheduledScanLastOutcome__c
        );
        System.assertEquals(
            'None',
            scheduledState.ScheduledScanLastErrorClass__c
        );
        System.assertEquals(
            'Synthetic scheduled state.',
            scheduledState.ScheduledScanLastMessage__c
        );
    }

    private static Boolean hasWarning(
        SecurityObservatorySettingsService.EffectiveSettings result,
        String expectedSnippet
    ) {
        return hasWarning(result.warnings, expectedSnippet);
    }

    private static Boolean hasWarning(
        List<String> warnings,
        String expectedSnippet
    ) {
        for (String warningMessage : warnings) {
            if (
                warningMessage != null &&
                warningMessage.contains(expectedSnippet)
            ) {
                return true;
            }
        }

        return false;
    }
}
