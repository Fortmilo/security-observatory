@IsTest
private class SecurityScanStoragePreflightServiceTest {
    private static final String SAFE_ORG_ID = 'synthetic-local-scope';

    @IsTest
    static void serialisesExactElevenFieldDtoAllowList() {
        configureDirectProviders(
            currentState('Production', 'Balanced', 2, 1, 1, false),
            storageCapacity(100, 25),
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                true,
                false
            )
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();
        Map<String, Object> serialised = (Map<String, Object>) JSON.deserializeUntyped(
            JSON.serialize(result)
        );

        System.assertEquals(
            new Set<String>{
                'state',
                'classification',
                'evidenceDetailLevel',
                'completedTreeCap',
                'retainedCompletedTreeCount',
                'retainedFailedTreeCount',
                'boundedDeletionCandidateCount',
                'storageStateLabel',
                'message',
                'requiresExplicitConsent',
                'scheduledExecutionAllowed'
            },
            serialised.keySet()
        );
        System.assertEquals(11, serialised.size());
    }

    @IsTest
    static void nativeCapacityNeedsNoCalloutOrSelfCredential() {
        SecurityScanStoragePreflightService.resetProviders();
        setZeroSbsOutcomeRowReservationProvider();
        setInMemorySourceOrgDataGateway();
        SecurityScanStoragePreflightService.currentStateProvider = new DirectCurrentStateProvider(
            currentState('DeveloperEdition', 'TopIssues', 0, 0, 0, false)
        );
        StubStorageCapacityProvider capacityProvider = new StubStorageCapacityProvider(
            storageCapacity(5, 1)
        );
        SecurityScanStoragePreflightService.storageCapacityProvider = capacityProvider;
        Integer calloutsBefore = Limits.getCallouts();

        SecurityScanStoragePreflightService.ScanCapacityDecision result = SecurityScanStoragePreflightService.evaluateForScanStart(
            false,
            new List<String>{ 'connected_apps' }
        );

        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_READY,
            result.state,
            'A missing self-callout setup cannot block a fitting Top Issues plan.'
        );
        System.assertEquals(24, result.fixedScanRows);
        System.assertEquals(
            3,
            SecurityScanStoragePreflightService.validateStorageCapacity(
                    storageCapacity(5, 1)
                )
                .conservativeAvailableStorageMb,
            'Whole-MB OrgLimits values must never overstate the capacity that Setup can report fractionally.'
        );
        System.assertEquals(
            504,
            result.connectedAppRetentionLimit,
            'With no current SBS registry, the 24-row fixed plan leaves floor(3,020 KB / 6 KB) = 503 retained apps.'
        );
        System.assertEquals(1, capacityProvider.invocationCount);
        System.assertEquals(
            calloutsBefore,
            Limits.getCallouts(),
            'Native OrgLimits-backed storage preflight must not consume a callout.'
        );
    }

    @IsTest
    static void invalidOrMissingNativeCapacityFailsClosed() {
        List<SecurityScanStoragePreflightService.StorageCapacitySnapshot> invalidSnapshots = new List<SecurityScanStoragePreflightService.StorageCapacitySnapshot>{
            null,
            storageCapacity(null, 1),
            storageCapacity(5, null),
            storageCapacity(-1, 0),
            storageCapacity(5, -1),
            storageCapacity(5, 6),
            storageCapacity(5.5, 1),
            storageCapacity(5, 1.5),
            storageCapacity(Decimal.valueOf('2147483648'), 1)
        };

        for (
            SecurityScanStoragePreflightService.StorageCapacitySnapshot snapshot : invalidSnapshots
        ) {
            StubStorageCapacityProvider provider = new StubStorageCapacityProvider(
                snapshot
            );
            setProviders(
                new DirectCurrentStateProvider(
                    currentState('Production', 'TopIssues', 0, 0, 0, false)
                ),
                provider,
                provedSafeBoundProvider()
            );

            SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();
            assertSafeUnavailable(result);
            System.assertEquals(1, provider.invocationCount);
            System.assert(
                result.message.contains(
                    'native Salesforce data-storage capacity'
                )
            );
        }
    }

    @IsTest
    static void validMaxPersistsAndRefreshesWithoutPersistingUsage() {
        User packagedAdmin = SecurityObservatoryTestAccess.createAdminUser(
            'premax'
        );
        SecuritySourceOrgService.SourceOrgDataGateway originalSourceOrgGateway = SecuritySourceOrgService.sourceOrgDataGateway;
        Security_Source_Org__c originalCachedLocalSourceOrg = SecuritySourceOrgService.cachedLocalSourceOrg;
        String originalCachedOrganizationContextOrgId = SecuritySourceOrgService.cachedOrganizationContextOrgId;
        SecuritySourceOrgService.OrganizationContext originalCachedOrganizationContext = SecuritySourceOrgService.cachedOrganizationContext;

        try {
            SecuritySourceOrgService.cachedLocalSourceOrg = null;
            SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
            SecuritySourceOrgService.cachedOrganizationContext = null;
            System.runAs(packagedAdmin) {
                assertValidMaxPersistsAndRefreshesWithoutPersistingUsage();
            }
        } finally {
            SecuritySourceOrgService.sourceOrgDataGateway = originalSourceOrgGateway;
            SecuritySourceOrgService.cachedLocalSourceOrg = originalCachedLocalSourceOrg;
            SecuritySourceOrgService.cachedOrganizationContextOrgId = originalCachedOrganizationContextOrgId;
            SecuritySourceOrgService.cachedOrganizationContext = originalCachedOrganizationContext;
            SecurityScanStoragePreflightService.resetProviders();
        }
    }

    private static void assertValidMaxPersistsAndRefreshesWithoutPersistingUsage() {
        StubStorageCapacityProvider firstCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(100, 25)
        );
        setProvidersWithoutSourceOrgStub(
            new DirectCurrentStateProvider(
                currentState('Production', 'TopIssues', 0, 0, 0, false)
            ),
            firstCapacityProvider,
            provedSafeBoundProvider()
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse firstResult = SecurityScanStoragePreflightService.evaluateManual();
        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_READY,
            firstResult.state
        );
        System.assertEquals(
            1,
            firstCapacityProvider.invocationCount,
            'The authoritative native capacity snapshot must be acquired once.'
        );

        Security_Source_Org__c storedSourceOrg = [
            SELECT Id, Data_Storage_Max_MB__c, Raw_Organization_Type__c
            FROM Security_Source_Org__c
            WHERE Org_Id__c = :UserInfo.getOrganizationId()
            LIMIT 1
        ];
        System.assertEquals(100, storedSourceOrg.Data_Storage_Max_MB__c);
        System.assertNotEquals(null, storedSourceOrg.Raw_Organization_Type__c);

        StubStorageCapacityProvider changedCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(200, 10)
        );
        setProvidersWithoutSourceOrgStub(
            new DirectCurrentStateProvider(
                currentState('Production', 'TopIssues', 0, 0, 0, false)
            ),
            changedCapacityProvider,
            provedSafeBoundProvider()
        );
        SecurityScanStoragePreflightService.evaluateManual();

        System.assertEquals(1, changedCapacityProvider.invocationCount);
        System.assertEquals(
            200,
            [
                SELECT Data_Storage_Max_MB__c
                FROM Security_Source_Org__c
                WHERE Id = :storedSourceOrg.Id
            ]
            .Data_Storage_Max_MB__c,
            'A changed valid Max must refresh the durable local context.'
        );

        StubStorageCapacityProvider invalidCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(null, 9)
        );
        setProvidersWithoutSourceOrgStub(
            new DirectCurrentStateProvider(
                currentState('Production', 'TopIssues', 0, 0, 0, false)
            ),
            invalidCapacityProvider,
            provedSafeBoundProvider()
        );
        assertSafeUnavailable(
            SecurityScanStoragePreflightService.evaluateManual()
        );

        System.assertEquals(1, invalidCapacityProvider.invocationCount);
        System.assertEquals(
            200,
            [
                SELECT Data_Storage_Max_MB__c
                FROM Security_Source_Org__c
                WHERE Id = :storedSourceOrg.Id
            ]
            .Data_Storage_Max_MB__c,
            'Missing or invalid native capacity data must not overwrite the last valid Max.'
        );
        System.assertEquals(
            false,
            Schema.SObjectType.Security_Source_Org__c.fields.getMap()
                .containsKey('Data_Storage_Remaining_MB__c'),
            'Usage and calculated available capacity are transient and must not add a durable Remaining field.'
        );
        System.assertEquals(
            false,
            Schema.SObjectType.Security_Source_Org__c.fields.getMap()
                .containsKey('Data_Storage_Used_MB__c'),
            'Native DataStorageMB usage must remain transient.'
        );
    }

    @IsTest
    static void zeroConservativeCapacityBlocksWithoutBoundEvaluation() {
        for (Integer usedValue : new List<Integer>{ 4, 5 }) {
            StubBoundProvider boundProvider = new StubBoundProvider(
                new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                    true,
                    true,
                    false
                )
            );
            configureDirectProviders(
                currentState('Production', 'Balanced', 1, 0, 1, false),
                storageCapacity(5, usedValue),
                boundProvider.boundSnapshot
            );
            SecurityScanStoragePreflightService.coexistenceBoundProvider = boundProvider;

            SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();

            assertState(
                result,
                SecurityScanStoragePreflightService.STATE_BLOCKED,
                'Scan blocked'
            );
            System.assertEquals(0, boundProvider.invocationCount);
            System.assertEquals(false, result.requiresExplicitConsent);
            System.assertEquals(false, result.scheduledExecutionAllowed);
        }
    }

    @IsTest
    static void activeScanBlocksBeforeCapacityOrBoundProvidersRun() {
        DirectCurrentStateProvider currentProvider = new DirectCurrentStateProvider(
            currentState('Sandbox', 'TopIssues', 1, 0, 1, true)
        );
        StubStorageCapacityProvider capacityProvider = new StubStorageCapacityProvider(
            storageCapacity(100, 25)
        );
        StubBoundProvider boundProvider = new StubBoundProvider(
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                true,
                false
            )
        );
        setProviders(currentProvider, capacityProvider, boundProvider);

        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();

        assertState(
            result,
            SecurityScanStoragePreflightService.STATE_BLOCKED,
            'Scan blocked'
        );
        System.assertEquals(1, currentProvider.invocationCount);
        System.assertEquals(0, capacityProvider.invocationCount);
        System.assertEquals(0, boundProvider.invocationCount);
    }

    @IsTest
    static void selectedPlanBoundsUseConservativeNativeCapacity() {
        SecurityScanStoragePreflightService.resetProviders();
        setZeroSbsOutcomeRowReservationProvider();
        setInMemorySourceOrgDataGateway();
        SecurityScanStoragePreflightService.currentStateProvider = new DirectCurrentStateProvider(
            currentState('DeveloperEdition', 'TopIssues', 0, 0, 0, false)
        );
        StubStorageCapacityProvider capacityProvider = new StubStorageCapacityProvider(
            storageCapacity(5, 1)
        );
        SecurityScanStoragePreflightService.storageCapacityProvider = capacityProvider;

        SecurityScanStoragePreflightService.ScanCapacityDecision decision = SecurityScanStoragePreflightService.evaluateForScanStart(
            false,
            new List<String>{ 'connected_apps' }
        );
        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_READY,
            decision.state
        );
        System.assertEquals(
            24,
            decision.fixedScanRows,
            'The narrow plan prices scan/source-org and family status once; no current SBS registry reserves zero outcomes.'
        );
        System.assertEquals(
            504,
            decision.connectedAppRetentionLimit,
            'The narrow Top Issues plan uses the corrected 3 MB capacity and its source-derived 24-row bound.'
        );
        SecurityScanStoragePreflightService.ScanCapacityDecision fullDecision = SecurityScanStoragePreflightService.evaluateForScanStart(
            false,
            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS
        );
        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_READY,
            fullDecision.state,
            'The corrected Top Issues retained-depth contract fits the current three-MB conservative capacity.'
        );
        System.assertEquals(903, fullDecision.fixedScanRows);
        System.assertEquals(211, fullDecision.connectedAppRetentionLimit);
        SecurityScanStoragePreflightService.sbsOutcomeRowReservationProvider = new StubSbsOutcomeRowReservationProvider(
            -1,
            false
        );
        System.assertEquals(
            1403,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'TopIssues',
                SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS
            ),
            'The fail-closed 500-row SBS reservation is added to the corrected 903-row Top Issues plan.'
        );
        setZeroSbsOutcomeRowReservationProvider();
        System.assertEquals(
            2,
            capacityProvider.invocationCount,
            'Each independent preflight evaluation acquires capacity exactly once.'
        );
    }

    @IsTest
    static void fullPlanUsesActualQueueableSegmentsAndCapsEachSegment() {
        setZeroSbsOutcomeRowReservationProvider();
        System.assertEquals(
            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS,
            SecurityScanStoragePreflightService.defaultScannerKeys(),
            'Storage preflight must use the runtime full-scan order.'
        );
        List<SecurityScanStoragePreflightService.ExecutionSegmentRowBound> topIssuesSegments = SecurityScanStoragePreflightService.buildExecutionSegmentRowBounds(
            'TopIssues',
            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS
        );

        System.assertEquals(6, topIssuesSegments.size());
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.getFamilyCatalogue().size(),
            SecurityScanStoragePreflightService.SCANNER_FAMILY_STATUS_ROWS,
            'The reserved family-status rows must match the current saved-scan catalogue.'
        );
        System.assertEquals(
            new List<String>{ 'connected_apps' },
            topIssuesSegments[0].scannerKeys
        );
        System.assertEquals(
            new List<String>{ 'oauth_tokens' },
            topIssuesSegments[1].scannerKeys
        );
        System.assertEquals(
            new List<String>{
                'health_check',
                'user_security',
                'auth_sessions',
                'login_history',
                'identity_policy_drift'
            },
            topIssuesSegments[2].scannerKeys
        );
        System.assertEquals(
            new List<String>{ 'delegated_admin', 'login_access' },
            topIssuesSegments[3].scannerKeys
        );
        System.assertEquals(
            new List<String>{ 'certificates' },
            topIssuesSegments[4].scannerKeys
        );
        System.assertEquals(
            new List<String>{
                'named_credentials',
                'site_exposure',
                'api_access',
                'external_endpoints',
                'setup_audit',
                'data_exfiltration',
                'permission_risk',
                'package_licences',
                'permission_set_licences',
                'salesforce_user_licences'
            },
            topIssuesSegments[5].scannerKeys,
            'Named Credentials and the nine following non-callout scanners share the final Queueable transaction.'
        );
        System.assertEquals(
            new List<Integer>{ 2, 80, 218, 88, 54, 459 },
            new List<Integer>{
                topIssuesSegments[0].sourceBoundRows,
                topIssuesSegments[1].sourceBoundRows,
                topIssuesSegments[2].sourceBoundRows,
                topIssuesSegments[3].sourceBoundRows,
                topIssuesSegments[4].sourceBoundRows,
                topIssuesSegments[5].sourceBoundRows
            }
        );
        System.assertEquals(
            new List<Integer>{ 2, 80, 218, 88, 54, 459 },
            new List<Integer>{
                topIssuesSegments[0].boundedRows,
                topIssuesSegments[1].boundedRows,
                topIssuesSegments[2].boundedRows,
                topIssuesSegments[3].boundedRows,
                topIssuesSegments[4].boundedRows,
                topIssuesSegments[5].boundedRows
            }
        );
        for (
            SecurityScanStoragePreflightService.ExecutionSegmentRowBound segment : topIssuesSegments
        ) {
            System.assert(
                segment.boundedRows <=
                SecurityScanStoragePreflightService.APEX_DML_ROWS_PER_TRANSACTION
            );
        }
        System.assertEquals(true, topIssuesSegments[2].includesToolingStatus);
        System.assertEquals(false, topIssuesSegments[3].includesToolingStatus);
        System.assertEquals(false, topIssuesSegments[0].includesCompletionRows);
        System.assertEquals(true, topIssuesSegments[5].includesCompletionRows);

        System.assertEquals(
            903,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'TopIssues'
            )
        );
        System.assertEquals(
            40051,
            SecurityScanStoragePreflightService.resolveFixedScanRows('Balanced')
        );
        System.assertEquals(
            40051,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'Everything'
            ),
            'Evidence-level source differences remain inside segments that are already capped at 10,000 rows.'
        );
    }

    @IsTest
    static void segmentCapsImpossibleMaximaAndPreservesLowerCalloutBound() {
        setZeroSbsOutcomeRowReservationProvider();
        Integer connectedOnly = SecurityScanStoragePreflightService.resolveFixedScanRows(
            'TopIssues',
            new List<String>{ 'connected_apps' }
        );
        Integer connectedAndOAuth = SecurityScanStoragePreflightService.resolveFixedScanRows(
            'TopIssues',
            new List<String>{ 'connected_apps', 'oauth_tokens' }
        );
        System.assertEquals(24, connectedOnly);
        System.assertEquals(104, connectedAndOAuth);
        System.assert(connectedOnly < connectedAndOAuth);

        List<SecurityScanStoragePreflightService.ExecutionSegmentRowBound> connectedAndOAuthSegments = SecurityScanStoragePreflightService.buildExecutionSegmentRowBounds(
            'TopIssues',
            new List<String>{ 'connected_apps', 'oauth_tokens' }
        );
        System.assertEquals(2, connectedAndOAuthSegments.size());
        System.assertEquals(
            100,
            connectedAndOAuthSegments[1].sourceBoundRows,
            'The OAuth source maxima and final completion rows remain visible before the transaction cap.'
        );
        System.assertEquals(
            100,
            connectedAndOAuthSegments[1].boundedRows,
            'Impossible source/query maxima cannot make one Queueable transaction retain more than 10,000 new rows.'
        );
        System.assertEquals(
            77,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'TopIssues',
                new List<String>{ 'health_check' }
            ),
            'A solo callout segment below the DML ceiling keeps its genuine source-derived lower bound.'
        );
    }

    @IsTest
    static void sharedRowsSelectionAndEvidenceDifferencesRemainSourceBound() {
        setZeroSbsOutcomeRowReservationProvider();
        Integer connectedOnly = SecurityScanStoragePreflightService.resolveFixedScanRows(
            'TopIssues',
            new List<String>{ 'connected_apps' }
        );
        System.assertEquals(
            connectedOnly,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'TopIssues',
                new List<String>{ 'connected_apps', 'connected_apps' }
            ),
            'Duplicate scanner keys must not increase the bound.'
        );
        System.assertEquals(
            58,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'TopIssues',
                new List<String>{ 'login_history' }
            ),
            'Unselected scanner maxima contribute zero.'
        );
        System.assertEquals(
            1033,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'Balanced',
                new List<String>{ 'login_history' }
            )
        );
        System.assertEquals(
            1033,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'Everything',
                new List<String>{ 'login_history' }
            ),
            'Only the source-proven Login History evidence difference changes this unsaturated plan.'
        );

        Map<String, SecurityScanStoragePreflightService.ScannerRowBound> everythingBounds = SecurityScanStoragePreflightService.buildScannerRowBounds(
            'Everything'
        );
        Map<String, SecurityScanStoragePreflightService.ScannerRowBound> balancedBounds = SecurityScanStoragePreflightService.buildScannerRowBounds(
            'Balanced'
        );
        Map<String, SecurityScanStoragePreflightService.ScannerRowBound> topIssuesBounds = SecurityScanStoragePreflightService.buildScannerRowBounds(
            'TopIssues'
        );
        System.assertEquals(9, topIssuesBounds.get('login_history').metricRows);
        System.assertEquals(
            25,
            topIssuesBounds.get('login_history').detailRows
        );
        System.assertEquals(
            1000,
            balancedBounds.get('login_history').detailRows
        );
        System.assertEquals(
            1000,
            everythingBounds.get('login_history').detailRows
        );
        System.assertEquals(
            2,
            SecurityScanStoragePreflightService.FIXED_SCAN_AND_SOURCE_ORG_ROWS
        );
        System.assertEquals(
            20,
            SecurityScanStoragePreflightService.SCANNER_FAMILY_STATUS_ROWS
        );
        System.assertEquals(
            500,
            SecurityScanStoragePreflightService.MAX_SBS_CONTROL_OUTCOME_ROWS
        );
        System.assertEquals(
            SecuritySbsXmlParserService.MAX_CONTROL_COUNT,
            SecurityScanStoragePreflightService.MAX_SBS_CONTROL_OUTCOME_ROWS,
            'The SBS outcome maximum is the actual accepted registry parser control cap.'
        );
        System.assertEquals(
            1,
            SecurityScanStoragePreflightService.MAX_TOOLING_PREFLIGHT_STATUS_ROWS
        );
        System.assertEquals(20, everythingBounds.size());
        System.assertEquals(
            2,
            everythingBounds.get('connected_apps').totalNewRows()
        );
        System.assertEquals(
            0,
            everythingBounds.get('connected_apps').assetSnapshotRows
        );
        System.assertEquals(
            8000,
            everythingBounds.get('oauth_tokens').assetUsageRows
        );
        System.assertEquals(
            25,
            topIssuesBounds.get('oauth_tokens').assetUsageRows
        );
        System.assertEquals(
            50000,
            everythingBounds.get('oauth_tokens').assetRows
        );
        System.assertEquals(
            50000,
            everythingBounds.get('oauth_tokens').assetSourceRows
        );
        System.assertEquals(
            25000,
            everythingBounds.get('external_endpoints').assetRows
        );
        System.assertEquals(
            101000,
            everythingBounds.get('package_licences').detailRows
        );
        System.assertEquals(
            1000,
            everythingBounds.get('package_licences').assetUsageRows
        );
        System.assertEquals(
            1000,
            everythingBounds.get('permission_set_licences').assetUsageRows
        );
        System.assertEquals(
            1000,
            everythingBounds.get('salesforce_user_licences').assetUsageRows
        );
        for (
            String licenceFamilyKey : new List<String>{
                'package_licences',
                'permission_set_licences',
                'salesforce_user_licences'
            }
        ) {
            System.assertEquals(
                0,
                balancedBounds.get(licenceFamilyKey).assetUsageRows,
                'Balanced assignment usage remains zero.'
            );
            System.assertEquals(
                0,
                topIssuesBounds.get(licenceFamilyKey).assetUsageRows,
                'Top Issues assignment usage remains zero.'
            );
        }

        List<SecurityScanStoragePreflightService.ExecutionSegmentRowBound> everythingSegments = SecurityScanStoragePreflightService.buildExecutionSegmentRowBounds(
            'Everything',
            SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS
        );
        SecurityScanStoragePreflightService.ExecutionSegmentRowBound finalEverythingSegment = everythingSegments[
            everythingSegments.size() - 1
        ];
        System.assertEquals(
            919685,
            finalEverythingSegment.sourceBoundRows,
            'The final-segment source bound uses 1,000 for each licence assignment family and reserves all 20 family statuses.'
        );
        System.assertEquals(
            10000,
            finalEverythingSegment.boundedRows,
            'The final segment remains capped at the transaction ceiling.'
        );

        System.assertEquals(
            9037,
            SecurityScanStoragePreflightService.resolveFixedScanRows(
                'Everything',
                new List<String>{
                    'health_check',
                    'certificates',
                    'named_credentials'
                }
            ),
            'The Tooling status and completion rows are each priced once across separate Tooling segments.'
        );
        System.assertEquals(
            3,
            SecurityScanStoragePreflightService.getConnectedAppRowsPerRetainedApp()
        );
    }

    @IsTest
    static void conservativeWholeMbCapacityAndOperationalCeilingRemainBounded() {
        SecurityScanStoragePreflightService.resetProviders();
        setZeroSbsOutcomeRowReservationProvider();
        setInMemorySourceOrgDataGateway();
        SecurityScanStoragePreflightService.currentStateProvider = new DirectCurrentStateProvider(
            currentState('Sandbox', 'TopIssues', 0, 0, 0, false)
        );
        SecurityScanStoragePreflightService.storageCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(2, 0)
        );

        SecurityScanStoragePreflightService.ScanCapacityDecision oneMbDecision = SecurityScanStoragePreflightService.evaluateForScanStart(
            true,
            new List<String>{ 'connected_apps' }
        );
        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_READY,
            oneMbDecision.state,
            'After the one-MB granularity correction, one conservative MB can fit only the fixed Top Issues footprint and a bounded Connected App remainder.'
        );
        System.assertEquals(162, oneMbDecision.connectedAppRetentionLimit);

        SecurityScanStoragePreflightService.storageCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(1000, 0)
        );
        SecurityScanStoragePreflightService.ScanCapacityDecision cappedDecision = SecurityScanStoragePreflightService.evaluateForScanStart(
            false,
            new List<String>{ 'connected_apps' }
        );
        System.assertEquals(
            SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit(),
            cappedDecision.connectedAppRetentionLimit
        );
        System.assertEquals(
            3332,
            SecurityScanStoragePreflightService.getMaxConnectedAppRetentionLimit(),
            'The ceiling must be floor((10,000 DML rows - 3 fixed rows) / 3 rows per retained app).'
        );
    }

    @IsTest
    static void sbsReservationUsesActualBoundAndFailsClosed() {
        SecurityScanStoragePreflightService.resetProviders();
        try {
            SecurityScanStoragePreflightService.sbsOutcomeRowReservationProvider = new StubSbsOutcomeRowReservationProvider(
                0,
                false
            );
            System.assertEquals(
                24,
                SecurityScanStoragePreflightService.resolveFixedScanRows(
                    'TopIssues',
                    new List<String>{ 'connected_apps' }
                ),
                'No current SBS registry must reserve zero outcome rows.'
            );

            SecurityScanStoragePreflightService.sbsOutcomeRowReservationProvider = new StubSbsOutcomeRowReservationProvider(
                7,
                false
            );
            System.assertEquals(
                31,
                SecurityScanStoragePreflightService.resolveFixedScanRows(
                    'TopIssues',
                    new List<String>{ 'connected_apps' }
                )
            );

            SecurityScanStoragePreflightService.sbsOutcomeRowReservationProvider = new StubSbsOutcomeRowReservationProvider(
                -1,
                false
            );
            System.assertEquals(
                524,
                SecurityScanStoragePreflightService.resolveFixedScanRows(
                    'TopIssues',
                    new List<String>{ 'connected_apps' }
                ),
                'An invalid registry count must reserve the full writer maximum.'
            );

            SecurityScanStoragePreflightService.sbsOutcomeRowReservationProvider = new StubSbsOutcomeRowReservationProvider(
                null,
                true
            );
            System.assertEquals(
                524,
                SecurityScanStoragePreflightService.resolveFixedScanRows(
                    'TopIssues',
                    new List<String>{ 'connected_apps' }
                ),
                'A registry reservation exception must fail closed at 500 rows.'
            );
        } finally {
            SecurityScanStoragePreflightService.resetProviders();
        }
    }

    @IsTest
    static void stampedSbsCapacityRecheckUsesBoundedReservationAndFailsClosed() {
        StubStorageCapacityProvider readyCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(5, 1)
        );
        SecurityScanStoragePreflightService.storageCapacityProvider = readyCapacityProvider;

        SecurityScanStoragePreflightService.ScanCapacityDecision readyDecision = SecurityScanStoragePreflightService.recheckStampedSbsCapacity(
            'TopIssues',
            new List<String>{ 'connected_apps' },
            7
        );

        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_READY,
            readyDecision.state
        );
        System.assertEquals(
            31,
            readyDecision.fixedScanRows,
            'The recheck must reserve the seven validated controls in addition to the 24-row Connected Apps plan.'
        );
        System.assertEquals(
            501,
            readyDecision.connectedAppRetentionLimit,
            'After the stamped SBS reservation, floor((3,072 KB - 60 KB) / 6 KB) retained apps remain.'
        );
        System.assertEquals(
            'Storage preflight confirmed the stamped SBS outcome bound.',
            readyDecision.message
        );
        System.assertEquals(1, readyCapacityProvider.invocationCount);

        SecurityScanStoragePreflightService.storageCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(2, 0)
        );
        SecurityScanStoragePreflightService.ScanCapacityDecision blockedDecision = SecurityScanStoragePreflightService.recheckStampedSbsCapacity(
            'TopIssues',
            new List<String>{ 'connected_apps' },
            SecuritySbsXmlParserService.MAX_CONTROL_COUNT
        );

        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_BLOCKED,
            blockedDecision.state
        );
        System.assertEquals(524, blockedDecision.fixedScanRows);
        System.assertEquals(0, blockedDecision.connectedAppRetentionLimit);
        System.assertEquals(
            'Insufficient Salesforce data storage for the selected scan. No scan was queued. Free Salesforce data storage or select a lower evidence level before retrying.',
            blockedDecision.message
        );

        SecurityScanStoragePreflightService.storageCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(null, 1)
        );
        SecurityScanStoragePreflightService.ScanCapacityDecision unavailableDecision = SecurityScanStoragePreflightService.recheckStampedSbsCapacity(
            'TopIssues',
            new List<String>{ 'connected_apps' },
            7
        );

        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_UNAVAILABLE,
            unavailableDecision.state
        );
        System.assertEquals(31, unavailableDecision.fixedScanRows);
        System.assertEquals(
            null,
            unavailableDecision.connectedAppRetentionLimit
        );
        System.assertEquals(
            'Storage preflight is unavailable because a safe replacement-size bound has not been proved. No scan was queued and no evidence was deleted.',
            unavailableDecision.message
        );
    }

    @IsTest
    static void injectedProvedManualCoexistenceReturnsReady() {
        configureDirectProviders(
            currentState('Sandbox', 'Balanced', 1, 0, 1, false),
            storageCapacity(100, 25),
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                true,
                false
            )
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();

        assertState(
            result,
            SecurityScanStoragePreflightService.STATE_READY,
            'Capacity available'
        );
        System.assertEquals(2, result.completedTreeCap);
        System.assertEquals(false, result.requiresExplicitConsent);
        System.assertEquals(true, result.scheduledExecutionAllowed);
        System.assertEquals(0, result.boundedDeletionCandidateCount);
    }

    @IsTest
    static void injectedManualReplacementNeedReturnsConsentRequired() {
        configureDirectProviders(
            currentState('DeveloperEdition', 'Everything', 1, 1, 1, false),
            storageCapacity(100, 25),
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                false,
                true
            )
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();

        assertState(
            result,
            SecurityScanStoragePreflightService.STATE_CONSENT_REQUIRED,
            'Replacement consent required'
        );
        System.assertEquals(1, result.completedTreeCap);
        System.assertEquals(1, result.boundedDeletionCandidateCount);
        System.assertEquals(true, result.requiresExplicitConsent);
        System.assertEquals(false, result.scheduledExecutionAllowed);
        System.assert(
            result.message.contains('explicitly consent to this deletion')
        );
    }

    @IsTest
    static void injectedScheduledReplacementNeedBlocksWithoutConsent() {
        configureDirectProviders(
            currentState('Sandbox', 'Everything', 1, 0, 1, false),
            storageCapacity(100, 25),
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                false,
                true
            )
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateScheduled();

        assertState(
            result,
            SecurityScanStoragePreflightService.STATE_BLOCKED,
            'Scan blocked'
        );
        System.assertEquals(1, result.boundedDeletionCandidateCount);
        System.assertEquals(false, result.requiresExplicitConsent);
        System.assertEquals(false, result.scheduledExecutionAllowed);
    }

    @IsTest
    static void injectedInsufficientCapacityWithoutCandidateBlocks() {
        configureDirectProviders(
            currentState('Production', 'TopIssues', 0, 0, 0, false),
            storageCapacity(100, 25),
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                false,
                true
            )
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();

        assertState(
            result,
            SecurityScanStoragePreflightService.STATE_BLOCKED,
            'Scan blocked'
        );
        System.assertEquals(0, result.boundedDeletionCandidateCount);
    }

    @IsTest
    static void unknownEverythingPolicyIsUnavailableBeforeCapacityRead() {
        DirectCurrentStateProvider currentProvider = new DirectCurrentStateProvider(
            currentState('Unknown', 'Everything', 0, 0, 0, false)
        );
        StubStorageCapacityProvider capacityProvider = new StubStorageCapacityProvider(
            storageCapacity(100, 25)
        );
        StubBoundProvider boundProvider = new StubBoundProvider(
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                true,
                false
            )
        );
        setProviders(currentProvider, capacityProvider, boundProvider);

        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();

        assertState(
            result,
            SecurityScanStoragePreflightService.STATE_UNAVAILABLE,
            'Storage preflight unavailable'
        );
        System.assertEquals(null, result.completedTreeCap);
        System.assertEquals(0, capacityProvider.invocationCount);
        System.assertEquals(0, boundProvider.invocationCount);
    }

    @IsTest
    static void nullAndUnsupportedProviderValuesFailClosed() {
        DirectCurrentStateProvider nullProvider = new DirectCurrentStateProvider(
            null
        );
        SecurityScanStoragePreflightService.currentStateProvider = nullProvider;
        SecurityScanStoragePreflightService.StoragePreflightResponse nullResult = SecurityScanStoragePreflightService.evaluateManual();
        assertState(
            nullResult,
            SecurityScanStoragePreflightService.STATE_UNAVAILABLE,
            'Storage preflight unavailable'
        );

        configureDirectProviders(
            currentState('Production', 'Unsupported', 0, 0, 0, false),
            storageCapacity(100, 25),
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                true,
                false
            )
        );
        SecurityScanStoragePreflightService.StoragePreflightResponse unsupportedResult = SecurityScanStoragePreflightService.evaluateManual();
        assertState(
            unsupportedResult,
            SecurityScanStoragePreflightService.STATE_UNAVAILABLE,
            'Storage preflight unavailable'
        );

        SecurityScanStoragePreflightService.CurrentStateSnapshot invalidCounts = currentState(
            'Production',
            'TopIssues',
            0,
            0,
            0,
            false
        );
        invalidCounts.retainedCompletedTreeCount = null;
        configureDirectProviders(
            invalidCounts,
            storageCapacity(100, 25),
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                true,
                false
            )
        );
        assertState(
            SecurityScanStoragePreflightService.evaluateManual(),
            SecurityScanStoragePreflightService.STATE_UNAVAILABLE,
            'Storage preflight unavailable'
        );
    }

    @IsTest
    static void providerExceptionsFailClosedWithoutLeakingRawValues() {
        SecurityScanStoragePreflightService.currentStateProvider = new ThrowingCurrentStateProvider();
        SecurityScanStoragePreflightService.StoragePreflightResponse currentFailure = SecurityScanStoragePreflightService.evaluateManual();
        assertSafeUnavailable(currentFailure);

        setProviders(
            new DirectCurrentStateProvider(
                currentState('Production', 'TopIssues', 0, 0, 0, false)
            ),
            new ThrowingStorageCapacityProvider(),
            new StubBoundProvider(
                new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                    true,
                    true,
                    false
                )
            )
        );
        SecurityScanStoragePreflightService.StoragePreflightResponse capacityFailure = SecurityScanStoragePreflightService.evaluateManual();
        assertSafeUnavailable(capacityFailure);

        setProviders(
            new DirectCurrentStateProvider(
                currentState('Production', 'TopIssues', 0, 0, 0, false)
            ),
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            new ThrowingBoundProvider()
        );
        SecurityScanStoragePreflightService.StoragePreflightResponse boundFailure = SecurityScanStoragePreflightService.evaluateManual();
        assertSafeUnavailable(boundFailure);
    }

    @IsTest
    static void providersExecuteAtMostOnceAndOnlyDurableContextIsWritten() {
        User packagedAdmin = SecurityObservatoryTestAccess.createAdminUser(
            'preonce'
        );
        SecuritySourceOrgService.SourceOrgDataGateway originalSourceOrgGateway = SecuritySourceOrgService.sourceOrgDataGateway;
        Security_Source_Org__c originalCachedLocalSourceOrg = SecuritySourceOrgService.cachedLocalSourceOrg;
        String originalCachedOrganizationContextOrgId = SecuritySourceOrgService.cachedOrganizationContextOrgId;
        SecuritySourceOrgService.OrganizationContext originalCachedOrganizationContext = SecuritySourceOrgService.cachedOrganizationContext;

        try {
            SecuritySourceOrgService.cachedLocalSourceOrg = null;
            SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
            SecuritySourceOrgService.cachedOrganizationContext = null;
            System.runAs(packagedAdmin) {
                assertProvidersExecuteAtMostOnceAndOnlyDurableContextIsWritten();
            }
        } finally {
            SecuritySourceOrgService.sourceOrgDataGateway = originalSourceOrgGateway;
            SecuritySourceOrgService.cachedLocalSourceOrg = originalCachedLocalSourceOrg;
            SecuritySourceOrgService.cachedOrganizationContextOrgId = originalCachedOrganizationContextOrgId;
            SecuritySourceOrgService.cachedOrganizationContext = originalCachedOrganizationContext;
            SecurityScanStoragePreflightService.resetProviders();
        }
    }

    private static void assertProvidersExecuteAtMostOnceAndOnlyDurableContextIsWritten() {
        DirectCurrentStateProvider currentProvider = new DirectCurrentStateProvider(
            currentState('Production', 'Balanced', 1, 1, 1, false)
        );
        StubStorageCapacityProvider capacityProvider = new StubStorageCapacityProvider(
            storageCapacity(100, 25)
        );
        StubBoundProvider boundProvider = new StubBoundProvider(
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                true,
                false
            )
        );
        setProvidersWithoutSourceOrgStub(
            currentProvider,
            capacityProvider,
            boundProvider
        );
        Integer dmlBefore = Limits.getDmlStatements();

        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();

        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_READY,
            result.state
        );
        System.assertEquals(1, currentProvider.invocationCount);
        System.assertEquals(1, capacityProvider.invocationCount);
        System.assertEquals(1, boundProvider.invocationCount);
        System.assertEquals(
            dmlBefore + 2,
            Limits.getDmlStatements(),
            'First use inserts one local source row and writes its validated Max once.'
        );
        Security_Source_Org__c storedSourceOrg = [
            SELECT Data_Storage_Max_MB__c
            FROM Security_Source_Org__c
            WHERE Org_Id__c = :UserInfo.getOrganizationId()
            LIMIT 1
        ];
        System.assertEquals(100, storedSourceOrg.Data_Storage_Max_MB__c);
    }

    @IsTest
    static void nullBoundProviderSlotUsesDeterministicDefault() {
        setZeroSbsOutcomeRowReservationProvider();
        setInMemorySourceOrgDataGateway();
        SecurityScanStoragePreflightService.currentStateProvider = new DirectCurrentStateProvider(
            currentState('Production', 'TopIssues', 0, 0, 0, false)
        );
        SecurityScanStoragePreflightService.storageCapacityProvider = new StubStorageCapacityProvider(
            storageCapacity(100, 25)
        );
        SecurityScanStoragePreflightService.coexistenceBoundProvider = null;
        SecurityScanStoragePreflightService.StoragePreflightResponse result = SecurityScanStoragePreflightService.evaluateManual();

        assertState(
            result,
            SecurityScanStoragePreflightService.STATE_READY,
            'Capacity available'
        );
        System.assertEquals(
            new Set<String>{
                'Completed',
                'Completed With Warnings',
                'Failed',
                'Error',
                'Queued',
                'Running'
            },
            SecurityScanStoragePreflightService.scopedScanStatuses()
        );
    }

    @IsTest
    static void readOnlyStateProviderSupportsSafeFirstScanAndLegacyScope() {
        ReadOnlyStateProvider provider = new ReadOnlyStateProvider();
        provider.settings = effectiveSettings('Sandbox', 'TopIssues');
        provider.sourceOrgIds = new List<Id>();
        provider.sourceAwareScans = new List<Security_Scan__c>();
        provider.legacyScans = new List<Security_Scan__c>();
        setProviders(
            provider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse firstScan = SecurityScanStoragePreflightService.evaluateManual();
        assertState(
            firstScan,
            SecurityScanStoragePreflightService.STATE_READY,
            'Capacity available'
        );
        System.assertEquals(0, firstScan.retainedCompletedTreeCount);
        System.assertEquals(1, provider.legacyInvocationCount);

        provider = new ReadOnlyStateProvider();
        provider.settings = effectiveSettings('DeveloperEdition', 'Balanced');
        provider.sourceOrgIds = new List<Id>();
        provider.sourceAwareScans = new List<Security_Scan__c>();
        provider.legacyScans = scansForStatuses(
            new List<String>{
                'Completed',
                'Completed With Warnings',
                'Failed',
                'Error'
            }
        );
        setProviders(
            provider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse legacyResult = SecurityScanStoragePreflightService.evaluateManual();
        System.assertEquals(2, legacyResult.retainedCompletedTreeCount);
        System.assertEquals(2, legacyResult.retainedFailedTreeCount);
        System.assertEquals(0, legacyResult.boundedDeletionCandidateCount);
    }

    @IsTest
    static void readOnlyStateProviderUsesSourceAwareScopeAndBlocksAmbiguity() {
        ReadOnlyStateProvider sourceAwareProvider = new ReadOnlyStateProvider();
        sourceAwareProvider.settings = effectiveSettings(
            'Production',
            'Balanced'
        );
        sourceAwareProvider.sourceOrgIds = new List<Id>{ syntheticId(1) };
        sourceAwareProvider.sourceAwareScans = scansForStatuses(
            new List<String>{ 'Completed', 'Failed' }
        );
        sourceAwareProvider.legacyScans = scansForStatuses(
            new List<String>{ 'Running' }
        );
        setProviders(
            sourceAwareProvider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );

        SecurityScanStoragePreflightService.StoragePreflightResponse sourceAwareResult = SecurityScanStoragePreflightService.evaluateManual();
        System.assertEquals(
            SecurityScanStoragePreflightService.STATE_READY,
            sourceAwareResult.state
        );
        System.assertEquals(1, sourceAwareResult.retainedCompletedTreeCount);
        System.assertEquals(1, sourceAwareResult.retainedFailedTreeCount);
        System.assertEquals(0, sourceAwareProvider.legacyInvocationCount);

        ReadOnlyStateProvider ambiguousProvider = new ReadOnlyStateProvider();
        ambiguousProvider.settings = effectiveSettings(
            'Production',
            'Balanced'
        );
        ambiguousProvider.sourceOrgIds = new List<Id>{
            syntheticId(1),
            syntheticId(2)
        };
        setProviders(
            ambiguousProvider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );

        assertState(
            SecurityScanStoragePreflightService.evaluateManual(),
            SecurityScanStoragePreflightService.STATE_UNAVAILABLE,
            'Storage preflight unavailable'
        );
    }

    @IsTest
    static void readFailureLargeScopeAndUnexpectedStatusFailClosed() {
        SecurityScanStoragePreflightService.currentStateProvider = new ThrowingReadStateProvider();
        assertSafeUnavailable(
            SecurityScanStoragePreflightService.evaluateManual()
        );

        ReadOnlyStateProvider missingSettingsProvider = new ReadOnlyStateProvider();
        missingSettingsProvider.settings = null;
        setProviders(
            missingSettingsProvider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );
        assertSafeUnavailable(
            SecurityScanStoragePreflightService.evaluateManual()
        );

        ReadOnlyStateProvider nullScopeProvider = new ReadOnlyStateProvider();
        nullScopeProvider.settings = effectiveSettings(
            'Production',
            'TopIssues'
        );
        nullScopeProvider.sourceOrgIds = null;
        setProviders(
            nullScopeProvider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );
        assertSafeUnavailable(
            SecurityScanStoragePreflightService.evaluateManual()
        );

        ReadOnlyStateProvider nullSourceRowsProvider = new ReadOnlyStateProvider();
        nullSourceRowsProvider.settings = effectiveSettings(
            'Production',
            'TopIssues'
        );
        nullSourceRowsProvider.sourceOrgIds = new List<Id>{ syntheticId(1) };
        nullSourceRowsProvider.sourceAwareScans = null;
        setProviders(
            nullSourceRowsProvider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );
        assertSafeUnavailable(
            SecurityScanStoragePreflightService.evaluateManual()
        );

        ReadOnlyStateProvider largeProvider = new ReadOnlyStateProvider();
        largeProvider.settings = effectiveSettings('Sandbox', 'Balanced');
        largeProvider.sourceOrgIds = new List<Id>();
        largeProvider.sourceAwareScans = new List<Security_Scan__c>();
        largeProvider.legacyScans = new List<Security_Scan__c>();
        for (Integer index = 0; index < 1001; index++) {
            largeProvider.legacyScans.add(
                new Security_Scan__c(ScanStatus__c = 'Completed')
            );
        }
        setProviders(
            largeProvider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );
        assertSafeUnavailable(
            SecurityScanStoragePreflightService.evaluateManual()
        );

        ReadOnlyStateProvider unexpectedProvider = new ReadOnlyStateProvider();
        unexpectedProvider.settings = effectiveSettings(
            'Production',
            'TopIssues'
        );
        unexpectedProvider.sourceOrgIds = new List<Id>();
        unexpectedProvider.sourceAwareScans = new List<Security_Scan__c>();
        unexpectedProvider.legacyScans = scansForStatuses(
            new List<String>{ 'Unexpected', 'completed' }
        );
        setProviders(
            unexpectedProvider,
            new StubStorageCapacityProvider(storageCapacity(100, 25)),
            provedSafeBoundProvider()
        );
        assertSafeUnavailable(
            SecurityScanStoragePreflightService.evaluateManual()
        );
    }

    private static void configureDirectProviders(
        SecurityScanStoragePreflightService.CurrentStateSnapshot snapshot,
        SecurityScanStoragePreflightService.StorageCapacitySnapshot capacitySnapshot,
        SecurityScanStoragePreflightService.CoexistenceBoundSnapshot boundSnapshot
    ) {
        setProviders(
            new DirectCurrentStateProvider(snapshot),
            new StubStorageCapacityProvider(capacitySnapshot),
            new StubBoundProvider(boundSnapshot)
        );
    }

    private static void setProviders(
        SecurityScanStoragePreflightService.CurrentStateProvider currentProvider,
        SecurityScanStoragePreflightService.StorageCapacityProvider capacityProvider,
        SecurityScanStoragePreflightService.CoexistenceBoundProvider boundProvider
    ) {
        setInMemorySourceOrgDataGateway();
        setProvidersWithoutSourceOrgStub(
            currentProvider,
            capacityProvider,
            boundProvider
        );
    }

    private static void setProvidersWithoutSourceOrgStub(
        SecurityScanStoragePreflightService.CurrentStateProvider currentProvider,
        SecurityScanStoragePreflightService.StorageCapacityProvider capacityProvider,
        SecurityScanStoragePreflightService.CoexistenceBoundProvider boundProvider
    ) {
        SecurityScanStoragePreflightService.currentStateProvider = currentProvider;
        SecurityScanStoragePreflightService.storageCapacityProvider = capacityProvider;
        SecurityScanStoragePreflightService.coexistenceBoundProvider = boundProvider;
        setZeroSbsOutcomeRowReservationProvider();
    }

    private static void setInMemorySourceOrgDataGateway() {
        SecuritySourceOrgService.sourceOrgDataGateway = new InMemorySourceOrgDataGateway();
        SecuritySourceOrgService.cachedLocalSourceOrg = null;
        SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
        SecuritySourceOrgService.cachedOrganizationContext = null;
    }

    private class InMemorySourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        private Security_Source_Org__c localSourceOrg;

        protected override List<Security_Source_Org__c> queryLocalSourceOrg(
            String orgId
        ) {
            if (localSourceOrg == null) {
                String keyPrefix = Schema.SObjectType.Security_Source_Org__c
                    .getKeyPrefix();
                localSourceOrg = new Security_Source_Org__c(
                    Id = (Id) (keyPrefix + '000000000001'),
                    Name = 'Storage preflight source fixture',
                    Org_Id__c = orgId,
                    Org_Alias__c = 'Storage preflight source fixture',
                    Org_Type__c = 'Production',
                    Raw_Organization_Type__c = 'Enterprise Edition',
                    Is_Local__c = true,
                    Is_Active__c = true,
                    Last_Seen_At__c = System.now()
                );
            }

            return new List<Security_Source_Org__c>{ localSourceOrg };
        }

        protected override void updateLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            if (localSourceOrg == null) {
                localSourceOrg = new Security_Source_Org__c();
            }

            for (
                String fieldName : sourceOrg.getPopulatedFieldsAsMap().keySet()
            ) {
                localSourceOrg.put(fieldName, sourceOrg.get(fieldName));
            }
        }
    }

    private static void setZeroSbsOutcomeRowReservationProvider() {
        SecurityScanStoragePreflightService.sbsOutcomeRowReservationProvider = new StubSbsOutcomeRowReservationProvider(
            0,
            false
        );
    }

    private static SecurityScanStoragePreflightService.CurrentStateSnapshot currentState(
        String classification,
        String evidenceDetail,
        Integer completedCount,
        Integer failedCount,
        Integer candidateCount,
        Boolean activeScanPresent
    ) {
        SecurityScanStoragePreflightService.CurrentStateSnapshot snapshot = new SecurityScanStoragePreflightService.CurrentStateSnapshot();
        snapshot.classification = classification;
        snapshot.evidenceDetailLevel = evidenceDetail;
        snapshot.retainedCompletedTreeCount = completedCount;
        snapshot.retainedFailedTreeCount = failedCount;
        snapshot.boundedDeletionCandidateCount = candidateCount;
        snapshot.activeScanPresent = activeScanPresent;
        snapshot.available = true;
        return snapshot;
    }

    private static SecurityObservatorySettingsService.EffectiveSettings effectiveSettings(
        String classification,
        String evidenceDetail
    ) {
        SecurityObservatorySettingsService.EffectiveSettings settings = new SecurityObservatorySettingsService.EffectiveSettings();
        settings.orgClassification = classification;
        settings.exposureLevel = evidenceDetail;
        return settings;
    }

    private static SecurityScanStoragePreflightService.StorageCapacitySnapshot storageCapacity(
        Decimal maxStorageMb,
        Decimal usedStorageMb
    ) {
        SecurityScanStoragePreflightService.StorageCapacitySnapshot snapshot = new SecurityScanStoragePreflightService.StorageCapacitySnapshot();
        snapshot.maxStorageMb = maxStorageMb;
        snapshot.usedStorageMb = usedStorageMb;
        return snapshot;
    }

    private static List<Security_Scan__c> scansForStatuses(
        List<String> statuses
    ) {
        List<Security_Scan__c> scans = new List<Security_Scan__c>();
        for (String status : statuses) {
            scans.add(new Security_Scan__c(ScanStatus__c = status));
        }
        return scans;
    }

    private static Id syntheticId(Integer suffix) {
        return (Id) ('a0000000000000' + String.valueOf(suffix));
    }

    private static StubBoundProvider provedSafeBoundProvider() {
        return new StubBoundProvider(
            new SecurityScanStoragePreflightService.CoexistenceBoundSnapshot(
                true,
                true,
                false
            )
        );
    }

    private static void assertState(
        SecurityScanStoragePreflightService.StoragePreflightResponse result,
        String expectedState,
        String expectedLabel
    ) {
        System.assertEquals(expectedState, result.state);
        System.assertEquals(expectedLabel, result.storageStateLabel);
    }

    private static void assertSafeUnavailable(
        SecurityScanStoragePreflightService.StoragePreflightResponse result
    ) {
        assertState(
            result,
            SecurityScanStoragePreflightService.STATE_UNAVAILABLE,
            'Storage preflight unavailable'
        );
        String output = JSON.serialize(result);
        System.assertEquals(false, output.contains('raw-capacity-value'));
        System.assertEquals(false, output.contains('raw-provider-exception'));
        System.assertEquals(false, output.contains('HTTP 401'));
        System.assertEquals(false, output.contains('DataStorageMB'));
        System.assertEquals(
            false,
            output.contains('Security_Observatory_Self')
        );
        System.assertEquals(false, output.contains('/services/data/'));
    }

    private class DirectCurrentStateProvider extends SecurityScanStoragePreflightService.CurrentStateProvider {
        private SecurityScanStoragePreflightService.CurrentStateSnapshot snapshot;
        private Integer invocationCount = 0;

        DirectCurrentStateProvider(
            SecurityScanStoragePreflightService.CurrentStateSnapshot snapshot
        ) {
            this.snapshot = snapshot;
        }

        protected override SecurityScanStoragePreflightService.CurrentStateSnapshot loadCurrentState() {
            invocationCount++;
            return snapshot;
        }
    }

    private class ReadOnlyStateProvider extends SecurityScanStoragePreflightService.CurrentStateProvider {
        private SecurityObservatorySettingsService.EffectiveSettings settings;
        private List<Id> sourceOrgIds = new List<Id>();
        private List<Security_Scan__c> sourceAwareScans = new List<Security_Scan__c>();
        private List<Security_Scan__c> legacyScans = new List<Security_Scan__c>();
        private Integer legacyInvocationCount = 0;

        protected override SecurityObservatorySettingsService.EffectiveSettings loadEffectiveSettings() {
            return settings;
        }

        protected override String loadCurrentOrgId() {
            return SAFE_ORG_ID;
        }

        protected override List<Id> loadMatchingSourceOrgIds(
            String currentOrgId
        ) {
            System.assertEquals(SAFE_ORG_ID, currentOrgId);
            return sourceOrgIds;
        }

        protected override List<Security_Scan__c> loadSourceAwareScans(
            Id sourceOrgId
        ) {
            return sourceAwareScans;
        }

        protected override List<Security_Scan__c> loadLegacyScans(
            String currentOrgId
        ) {
            legacyInvocationCount++;
            System.assertEquals(SAFE_ORG_ID, currentOrgId);
            return legacyScans;
        }
    }

    private class ThrowingReadStateProvider extends SecurityScanStoragePreflightService.CurrentStateProvider {
        protected override SecurityObservatorySettingsService.EffectiveSettings loadEffectiveSettings() {
            return effectiveSettings('Production', 'TopIssues');
        }

        protected override String loadCurrentOrgId() {
            return SAFE_ORG_ID;
        }

        protected override List<Id> loadMatchingSourceOrgIds(
            String currentOrgId
        ) {
            throw new ForcedProviderException(
                'raw-provider-exception from read/FLS path'
            );
        }
    }

    private class StubStorageCapacityProvider extends SecurityScanStoragePreflightService.StorageCapacityProvider {
        private SecurityScanStoragePreflightService.StorageCapacitySnapshot snapshot;
        private Integer invocationCount = 0;

        StubStorageCapacityProvider(
            SecurityScanStoragePreflightService.StorageCapacitySnapshot snapshot
        ) {
            this.snapshot = snapshot;
        }

        protected override SecurityScanStoragePreflightService.StorageCapacitySnapshot loadDataStorageCapacity() {
            invocationCount++;
            return snapshot;
        }
    }

    private class StubSbsOutcomeRowReservationProvider extends SecurityScanStoragePreflightService.SbsOutcomeRowReservationProvider {
        private Integer reservedRows;
        private Boolean shouldThrow;

        StubSbsOutcomeRowReservationProvider(
            Integer reservedRows,
            Boolean shouldThrow
        ) {
            this.reservedRows = reservedRows;
            this.shouldThrow = shouldThrow;
        }

        protected override Integer loadReservedOutcomeRows() {
            if (shouldThrow == true) {
                throw new ForcedProviderException(
                    'forced SBS reservation failure'
                );
            }
            return reservedRows;
        }
    }

    private class StubBoundProvider extends SecurityScanStoragePreflightService.CoexistenceBoundProvider {
        private SecurityScanStoragePreflightService.CoexistenceBoundSnapshot boundSnapshot;
        private Integer invocationCount = 0;

        StubBoundProvider(
            SecurityScanStoragePreflightService.CoexistenceBoundSnapshot boundSnapshot
        ) {
            this.boundSnapshot = boundSnapshot;
        }

        protected override SecurityScanStoragePreflightService.CoexistenceBoundSnapshot evaluate(
            SecurityScanStoragePreflightService.CurrentStateSnapshot currentState,
            SecurityScanRetentionPolicyService.RetentionPolicyResult policy,
            Decimal maxStorageMb,
            Decimal conservativeAvailableStorageMb,
            List<String> scannerKeys
        ) {
            invocationCount++;
            return boundSnapshot;
        }
    }

    private class ThrowingCurrentStateProvider extends SecurityScanStoragePreflightService.CurrentStateProvider {
        protected override SecurityScanStoragePreflightService.CurrentStateSnapshot loadCurrentState() {
            throw new ForcedProviderException('raw-provider-exception current');
        }
    }

    private class ThrowingStorageCapacityProvider extends SecurityScanStoragePreflightService.StorageCapacityProvider {
        protected override SecurityScanStoragePreflightService.StorageCapacitySnapshot loadDataStorageCapacity() {
            throw new ForcedProviderException(
                'raw-provider-exception capacity'
            );
        }
    }

    private class ThrowingBoundProvider extends SecurityScanStoragePreflightService.CoexistenceBoundProvider {
        protected override SecurityScanStoragePreflightService.CoexistenceBoundSnapshot evaluate(
            SecurityScanStoragePreflightService.CurrentStateSnapshot currentState,
            SecurityScanRetentionPolicyService.RetentionPolicyResult policy,
            Decimal maxStorageMb,
            Decimal conservativeAvailableStorageMb,
            List<String> scannerKeys
        ) {
            throw new ForcedProviderException('raw-provider-exception bound');
        }
    }

    private class ForcedProviderException extends Exception {
    }
}
