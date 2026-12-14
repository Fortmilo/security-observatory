@IsTest
private class SecuritySourceOrgServiceTest {
    @IsTest
    static void userModeSetupCreatesOneRowAndViewerCanOnlyReuseIt() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcumadm'
        );
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'srcumvw'
        );
        Id sourceOrgId;
        System.runAs(adminUser) {
            Integer queriesBefore = Limits.getQueries();
            sourceOrgId = SecuritySourceOrgService.getOrCreateLocalSourceOrgUserMode();
            Integer dmlAfterCreate = Limits.getDmlStatements();
            System.assertEquals(
                sourceOrgId,
                SecuritySourceOrgService.getOrCreateLocalSourceOrgUserMode()
            );
            System.assertEquals(
                dmlAfterCreate,
                Limits.getDmlStatements(),
                'Reuse must not write.'
            );
            System.assert(
                Limits.getQueries() - queriesBefore <= 3,
                'Creation and reuse must use bounded current-org queries.'
            );
            Security_Source_Org__c retained = [
                SELECT
                    Name,
                    Org_Id__c,
                    Org_Alias__c,
                    Org_Type__c,
                    Is_Local__c,
                    Is_Active__c,
                    Last_Seen_At__c
                FROM Security_Source_Org__c
                WHERE Id = :sourceOrgId
                WITH USER_MODE
            ];
            System.assertEquals(
                UserInfo.getOrganizationId(),
                retained.Org_Id__c
            );
            System.assertEquals('LocalSourceOrg/build2', retained.Name);
            System.assertEquals('LocalSourceOrg/build2', retained.Org_Alias__c);
            System.assert(
                new Set<String>{ 'Sandbox', 'Production' }
                    .contains(retained.Org_Type__c)
            );
            System.assertEquals(true, retained.Is_Local__c);
            System.assertEquals(true, retained.Is_Active__c);
            System.assertNotEquals(null, retained.Last_Seen_At__c);
        }
        System.runAs(viewerUser) {
            System.assertEquals(
                false,
                Security_Source_Org__c.SObjectType.getDescribe().isCreateable()
            );
            Integer dmlBefore = Limits.getDmlStatements();
            System.assertEquals(
                sourceOrgId,
                SecuritySourceOrgService.getOrCreateLocalSourceOrgUserMode()
            );
            System.assertEquals(
                dmlBefore,
                Limits.getDmlStatements(),
                'Read-only Viewer may resolve an existing row without creating or normalising it.'
            );
        }
    }

    @IsTest
    static void userModeUniqueKeyRaceRequeriesThePersistedWinner() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcumdup'
        );
        System.runAs(adminUser) {
            SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;
            UserModeRaceContextProvider provider = new UserModeRaceContextProvider();
            try {
                clearHardeningSourceCaches();
                SecuritySourceOrgService.organizationContextProvider = provider;
                Id resolvedId = SecuritySourceOrgService.getOrCreateLocalSourceOrgUserMode();
                System.assertEquals(
                    provider.winnerId,
                    resolvedId,
                    'The real duplicate SaveResult must resolve to the persisted winner.'
                );
                System.assertEquals(
                    1,
                    provider.loadCount,
                    'Duplicate recovery must be bounded.'
                );
                List<Security_Source_Org__c> retained = [
                    SELECT Id, Name, Org_Id__c
                    FROM Security_Source_Org__c
                    WITH USER_MODE
                ];
                System.assertEquals(1, retained.size());
                System.assertEquals(
                    'Concurrent source winner',
                    retained[0].Name
                );
                System.assertEquals(
                    UserInfo.getOrganizationId(),
                    retained[0].Org_Id__c
                );
                System.assertEquals(resolvedId, retained[0].Id);
            } finally {
                SecuritySourceOrgService.organizationContextProvider = originalProvider;
                clearHardeningSourceCaches();
            }
        }
    }

    @IsTest
    static void userModeMissingSourceFailsForViewerAndUnprivilegedUser() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'srcdeny'
        );
        User unprivilegedUser = SecurityObservatoryTestAccess.createStandardUser(
            'srcnone'
        );
        System.runAs(viewerUser) {
            System.assertEquals(
                true,
                Security_Source_Org__c.SObjectType.getDescribe().isAccessible()
            );
            System.assertEquals(
                false,
                Security_Source_Org__c.SObjectType.getDescribe().isCreateable()
            );
            Integer dmlBefore = Limits.getDmlStatements();
            assertHardeningPreparationFailure('userMode');
            System.assertEquals(dmlBefore, Limits.getDmlStatements());
            System.assertEquals(
                0,
                [SELECT COUNT() FROM Security_Source_Org__c WITH USER_MODE]
            );
        }
        System.runAs(unprivilegedUser) {
            System.assertEquals(
                false,
                Security_Source_Org__c.SObjectType.getDescribe().isAccessible()
            );
            Integer queriesBefore = Limits.getQueries();
            Integer dmlBefore = Limits.getDmlStatements();
            assertHardeningPreparationFailure('userMode');
            System.assertEquals(
                queriesBefore,
                Limits.getQueries(),
                'Denied read must stop before querying.'
            );
            System.assertEquals(dmlBefore, Limits.getDmlStatements());
        }
    }

    @IsTest
    static void ordinarySourceOrgReadFailsClosedForStandardUserBeforeCharacterisation() {
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'srcb1'
        );
        System.runAs(standardUser) {
            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            try {
                clearHardeningSourceCaches();
                SecuritySourceOrgService.sourceOrgDataGateway = null;
                System.assertEquals(
                    false,
                    Security_Source_Org__c.SObjectType.getDescribe().isAccessible()
                );
                Integer dmlBefore = Limits.getDmlStatements();
                assertHardeningPreparationFailure('ordinary');
                System.assertEquals(
                    dmlBefore,
                    Limits.getDmlStatements(),
                    'A denied source-org read must not write.'
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                        WITH SYSTEM_MODE
                    ],
                    'A denied source-org read must not create a row.'
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
                clearHardeningSourceCaches();
            }
        }
    }

    @IsTest
    static void lockedSourceOrgReadFailsClosedForStandardUserBeforeCharacterisation() {
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'srcb2'
        );
        System.runAs(standardUser) {
            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            try {
                clearHardeningSourceCaches();
                SecuritySourceOrgService.sourceOrgDataGateway = null;
                System.assertEquals(
                    false,
                    Security_Source_Org__c.SObjectType.getDescribe().isAccessible()
                );
                Integer dmlBefore = Limits.getDmlStatements();
                assertHardeningPreparationFailure('locked');
                System.assertEquals(
                    dmlBefore,
                    Limits.getDmlStatements(),
                    'A denied locked source-org read must not write.'
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                        WITH SYSTEM_MODE
                    ],
                    'A denied locked source-org read must not create a row.'
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
                clearHardeningSourceCaches();
            }
        }
    }

    @IsTest
    static void sourceOrgTriggerPathFailsClosedForStandardUserBeforeCharacterisation() {
        User standardUser = SecurityObservatoryTestAccess.createStandardUser(
            'srcb3'
        );
        String correlationId =
            'REQ078-B3-' +
            String.valueOf(DateTime.now().getTime()) +
            '-' +
            String.valueOf(Crypto.getRandomInteger());
        System.runAs(standardUser) {
            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            try {
                clearHardeningSourceCaches();
                SecuritySourceOrgService.sourceOrgDataGateway = null;
                System.assertEquals(
                    false,
                    Security_Source_Org__c.SObjectType.getDescribe().isAccessible()
                );
                Security_Scan__c scan = buildScan(correlationId);
                scan.Source_Org__c = null;
                try {
                    Database.insert(scan, AccessLevel.SYSTEM_MODE);
                } catch (Exception ignored) {
                }
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan__c
                        WHERE CorrelationId__c = :correlationId
                        WITH SYSTEM_MODE
                    ],
                    'The trigger path must not retain the attempted scan.'
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                        WITH SYSTEM_MODE
                    ],
                    'The trigger path must not create a source-org row.'
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
                clearHardeningSourceCaches();
            }
        }
    }

    @IsTest
    static void userModeContextFailuresReturnOnlySafePreparationMessage() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcumerr'
        );
        System.runAs(adminUser) {
            SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;
            HardeningContextProvider provider = new HardeningContextProvider();
            try {
                clearHardeningSourceCaches();
                SecuritySourceOrgService.organizationContextProvider = provider;
                Integer dmlBefore = Limits.getDmlStatements();
                assertHardeningPreparationFailure('userMode');
                provider.throwOnLoad = true;
                assertHardeningPreparationFailure('userMode');
                System.assertEquals(2, provider.loadCount);
                System.assertEquals(dmlBefore, Limits.getDmlStatements());
                System.assertEquals(
                    0,
                    [SELECT COUNT() FROM Security_Source_Org__c WITH USER_MODE]
                );
            } finally {
                SecuritySourceOrgService.organizationContextProvider = originalProvider;
                clearHardeningSourceCaches();
            }
        }
    }

    @IsTest
    static void malformedRetainedContextFallsBackButUnknownStaysUnknown() {
        SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
        SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;
        HardeningSourceGateway gateway = new HardeningSourceGateway();
        StubOrganizationContextProvider provider = new StubOrganizationContextProvider(
            true,
            '  Enterprise Edition  '
        );
        try {
            SecuritySourceOrgService.sourceOrgDataGateway = gateway;
            SecuritySourceOrgService.organizationContextProvider = provider;
            List<Security_Source_Org__c> incomplete = new List<Security_Source_Org__c>{
                null,
                new Security_Source_Org__c(Org_Type__c = 'Sandbox'),
                new Security_Source_Org__c(
                    Org_Type__c = 'Legacy',
                    Raw_Organization_Type__c = 'Old Edition'
                ),
                new Security_Source_Org__c(
                    Raw_Organization_Type__c = 'Old Edition'
                )
            };
            for (Security_Source_Org__c retained : incomplete) {
                clearHardeningSourceCaches();
                gateway.rows = new List<Security_Source_Org__c>{ retained };
                SecuritySourceOrgService.OrganizationContext context = SecuritySourceOrgService.getCurrentOrganizationContext();
                System.assertEquals(true, context.isSandbox);
                System.assertEquals('Sandbox', context.operationalOrgType);
                System.assertEquals(
                    'Enterprise Edition',
                    context.rawOrganizationType
                );
                System.assertEquals(
                    UserInfo.getOrganizationId(),
                    gateway.requestedOrgId
                );
                System.assert(
                    context ===
                    SecuritySourceOrgService.getCurrentOrganizationContext(),
                    'Current-org context must be cached.'
                );
            }
            System.assertEquals(incomplete.size(), provider.loadCount);
            System.assertEquals(incomplete.size(), gateway.queryCount);
            for (
                String retainedType : new List<String>{ 'Sandbox', 'Unknown' }
            ) {
                clearHardeningSourceCaches();
                gateway.rows = new List<Security_Source_Org__c>{
                    new Security_Source_Org__c(
                        Org_Type__c = retainedType,
                        Raw_Organization_Type__c = '  Retained Edition  '
                    )
                };
                SecuritySourceOrgService.OrganizationContext context = SecuritySourceOrgService.getCurrentOrganizationContext();
                System.assertEquals(retainedType, context.operationalOrgType);
                System.assertEquals(
                    retainedType == 'Sandbox' ? true : null,
                    context.isSandbox
                );
                System.assertEquals(
                    'Retained Edition',
                    context.rawOrganizationType
                );
            }
            System.assertEquals(
                incomplete.size(),
                provider.loadCount,
                'Retained Unknown must not be promoted using current Organization evidence.'
            );
            System.assertEquals(0, gateway.insertCount);
            System.assertEquals(0, gateway.updateCount);
        } finally {
            SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            SecuritySourceOrgService.organizationContextProvider = originalProvider;
            clearHardeningSourceCaches();
        }
    }

    @IsTest
    static void invalidAuthoritativeContextsFailClosedWithoutCachingOrWriting() {
        SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
        SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;
        HardeningSourceGateway gateway = new HardeningSourceGateway();
        HardeningContextProvider provider = new HardeningContextProvider();
        SecuritySourceOrgService.OrganizationContext unsupported = new SecuritySourceOrgService.OrganizationContext(
            false,
            'Enterprise Edition'
        );
        unsupported.operationalOrgType = 'Unknown';
        try {
            SecuritySourceOrgService.sourceOrgDataGateway = gateway;
            SecuritySourceOrgService.organizationContextProvider = provider;
            for (
                SecuritySourceOrgService.OrganizationContext context : new List<SecuritySourceOrgService.OrganizationContext>{
                    null,
                    new SecuritySourceOrgService.OrganizationContext(
                        null,
                        'Enterprise Edition'
                    ),
                    new SecuritySourceOrgService.OrganizationContext(
                        false,
                        ' \t '
                    ),
                    unsupported
                }
            ) {
                clearHardeningSourceCaches();
                provider.context = context;
                assertHardeningPreparationFailure('context');
                System.assertEquals(
                    null,
                    SecuritySourceOrgService.cachedOrganizationContext
                );
                System.assertEquals(
                    null,
                    SecuritySourceOrgService.cachedOrganizationContextOrgId
                );
                System.assertEquals(
                    null,
                    SecuritySourceOrgService.cachedLocalSourceOrg
                );
            }
            System.assertEquals(4, provider.loadCount);
            System.assertEquals(0, gateway.insertCount);
            System.assertEquals(0, gateway.updateCount);
        } finally {
            SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            SecuritySourceOrgService.organizationContextProvider = originalProvider;
            clearHardeningSourceCaches();
        }
    }

    @IsTest
    static void queryAndInsertFailuresStayBoundedWithoutCachingCandidate() {
        SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
        SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;
        HardeningSourceGateway gateway = new HardeningSourceGateway();
        try {
            clearHardeningSourceCaches();
            SecuritySourceOrgService.sourceOrgDataGateway = gateway;
            SecuritySourceOrgService.organizationContextProvider = new StubOrganizationContextProvider(
                false,
                'Enterprise Edition'
            );
            gateway.rows = null;
            assertHardeningPreparationFailure('context');
            assertHardeningPreparationFailure('ordinary');
            gateway.rows = new List<Security_Source_Org__c>{
                new Security_Source_Org__c(),
                new Security_Source_Org__c()
            };
            assertHardeningPreparationFailure('context');
            assertHardeningPreparationFailure('ordinary');
            gateway.throwOnQuery = true;
            assertHardeningPreparationFailure('context');
            assertHardeningPreparationFailure('ordinary');
            System.assertEquals(6, gateway.queryCount);
            System.assertEquals(
                0,
                gateway.insertCount,
                'Invalid lookup evidence must never start a registration.'
            );
            gateway.throwOnQuery = false;
            gateway.rows = new List<Security_Source_Org__c>();
            assertHardeningPreparationFailure('ordinary');
            gateway.outcome = new SecuritySourceOrgService.SourceOrgInsertOutcome();
            assertHardeningPreparationFailure('ordinary');
            System.assertEquals(
                8,
                gateway.queryCount,
                'Rejected inserts must not be retried.'
            );
            System.assertEquals(2, gateway.insertCount);
            System.assertEquals(0, gateway.updateCount);
            System.assertEquals(
                null,
                SecuritySourceOrgService.cachedLocalSourceOrg
            );
        } finally {
            SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            SecuritySourceOrgService.organizationContextProvider = originalProvider;
            clearHardeningSourceCaches();
        }
    }

    @IsTest
    static void invalidCapacityAndWriteFailuresNeverRetainUnprovenMaximum() {
        SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
        HardeningSourceGateway gateway = new HardeningSourceGateway();
        try {
            clearHardeningSourceCaches();
            SecuritySourceOrgService.sourceOrgDataGateway = gateway;
            for (
                Decimal invalid : new List<Decimal>{
                    null,
                    -1,
                    1.5,
                    2147483648L
                }
            ) {
                String message;
                try {
                    SecuritySourceOrgService.retainDataStorageMaxMb(invalid);
                } catch (SecuritySourceOrgService.SecuritySourceOrgServiceException ex) {
                    message = ex.getMessage();
                }
                assertSafePreparationFailure(message);
            }
            System.assertEquals(
                0,
                gateway.queryCount,
                'Invalid capacity must fail before source lookup.'
            );
            Security_Source_Org__c cached = new Security_Source_Org__c(
                Org_Id__c = UserInfo.getOrganizationId(),
                Data_Storage_Max_MB__c = 5
            );
            SecuritySourceOrgService.cachedLocalSourceOrg = cached;
            gateway.throwOnUpdate = true;
            assertHardeningPreparationFailure('capacity');
            System.assertEquals(
                5,
                cached.Data_Storage_Max_MB__c,
                'A failed write must not advance cached capacity.'
            );
            gateway.throwTypedFailure = true;
            assertHardeningPreparationFailure('capacity');
            System.assertEquals(5, cached.Data_Storage_Max_MB__c);
            System.assertEquals(2, gateway.updateCount);
            System.assertEquals(0, gateway.insertCount);
        } finally {
            SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            clearHardeningSourceCaches();
        }
    }

    @IsTest
    static void nullProvidersRecoverRealContextAndPersistSanitisedSourceStrings() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcnull'
        );
        System.runAs(adminUser) {
            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;
            try {
                clearHardeningSourceCaches();
                SecuritySourceOrgService.sourceOrgDataGateway = null;
                SecuritySourceOrgService.organizationContextProvider = null;
                Organization actual = [
                    SELECT IsSandbox, OrganizationType
                    FROM Organization
                    LIMIT 1
                ];
                SecuritySourceOrgService.OrganizationContext context = SecuritySourceOrgService.getCurrentOrganizationContext();
                System.assertEquals(actual.IsSandbox, context.isSandbox);
                System.assertEquals(
                    actual.OrganizationType.trim(),
                    context.rawOrganizationType
                );
                System.assertNotEquals(
                    null,
                    SecuritySourceOrgService.sourceOrgDataGateway
                );
                Security_Source_Org__c source = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
                source.Org_Alias__c = 'Retained ' + SecurityIpTestInputs.IPV4;
                source.Raw_Organization_Type__c =
                    'Edition ' + SecurityIpTestInputs.IPV6;
                Database.update(source, AccessLevel.SYSTEM_MODE);
                clearHardeningSourceCaches();
                SecuritySourceOrgService.organizationContextProvider = new StubOrganizationContextProvider(
                    false,
                    'Must Not Replace Retained Evidence'
                );
                SecuritySourceOrgService.OrganizationContext retainedContext = SecuritySourceOrgService.getCurrentOrganizationContext();
                System.assertEquals(
                    'Edition [redacted]',
                    retainedContext.rawOrganizationType
                );
                Security_Scan__c scan = buildScan('SEC-COVERAGE-SAFE-SOURCE');
                scan.SourceOrgName__c = null;
                Database.insert(scan, AccessLevel.SYSTEM_MODE);
                Security_Scan__c stored = [
                    SELECT Source_Org__c, SourceOrgId__c, SourceOrgName__c
                    FROM Security_Scan__c
                    WHERE Id = :scan.Id
                ];
                System.assertEquals(source.Id, stored.Source_Org__c);
                System.assertEquals(
                    UserInfo.getOrganizationId(),
                    stored.SourceOrgId__c
                );
                System.assertEquals(
                    'Retained [redacted]',
                    stored.SourceOrgName__c
                );
                System.assertEquals(
                    'Edition [redacted]',
                    [
                        SELECT Raw_Organization_Type__c
                        FROM Security_Source_Org__c
                        WHERE Id = :source.Id
                    ]
                    .Raw_Organization_Type__c
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
                SecuritySourceOrgService.organizationContextProvider = originalProvider;
                clearHardeningSourceCaches();
            }
        }
    }

    private static void clearHardeningSourceCaches() {
        SecuritySourceOrgService.cachedLocalSourceOrg = null;
        SecuritySourceOrgService.cachedOrganizationContext = null;
        SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
    }

    private static void assertHardeningPreparationFailure(String operation) {
        String message;
        try {
            switch on operation {
                when 'userMode' {
                    SecuritySourceOrgService.getOrCreateLocalSourceOrgUserMode();
                }
                when 'context' {
                    SecuritySourceOrgService.getCurrentOrganizationContext();
                }
                when 'ordinary' {
                    SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
                }
                when 'locked' {
                    SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();
                }
                when 'capacity' {
                    SecuritySourceOrgService.retainDataStorageMaxMb(10);
                }
                when else {
                    System.assert(false, 'Unsupported test operation.');
                }
            }
        } catch (SecuritySourceOrgService.SecuritySourceOrgServiceException ex) {
            message = ex.getMessage();
        }
        assertSafePreparationFailure(message);
        SecurityIpTestInputs.assertAbsent(message);
    }

    private class HardeningContextProvider extends SecuritySourceOrgService.OrganizationContextProvider {
        SecuritySourceOrgService.OrganizationContext context;
        Boolean throwOnLoad = false;
        Integer loadCount = 0;
        protected override SecuritySourceOrgService.OrganizationContext loadCurrentOrganization() {
            loadCount++;
            if (throwOnLoad)
                throw new SourceOrgGatewayTestException(
                    'Source context ' + SecurityIpTestInputs.pair()
                );
            return context;
        }
    }

    private class UserModeRaceContextProvider extends SecuritySourceOrgService.OrganizationContextProvider {
        Id winnerId;
        Integer loadCount = 0;
        protected override SecuritySourceOrgService.OrganizationContext loadCurrentOrganization() {
            loadCount++;
            // The existing provider seam runs between the empty USER_MODE
            // lookup and candidate insert, modelling another writer's winner.
            Security_Source_Org__c winner = new Security_Source_Org__c(
                Name = 'Concurrent source winner',
                Org_Alias__c = 'Concurrent source winner',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Type__c = 'Production',
                Is_Local__c = true,
                Is_Active__c = true,
                Last_Seen_At__c = System.now()
            );
            Database.insert(winner, AccessLevel.SYSTEM_MODE);
            winnerId = winner.Id;
            return new SecuritySourceOrgService.OrganizationContext(
                false,
                'Enterprise Edition'
            );
        }
    }

    private class HardeningSourceGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        List<Security_Source_Org__c> rows = new List<Security_Source_Org__c>();
        SecuritySourceOrgService.SourceOrgInsertOutcome outcome;
        Boolean throwOnQuery = false;
        Boolean throwOnUpdate = false;
        Boolean throwTypedFailure = false;
        Integer queryCount = 0;
        Integer insertCount = 0;
        Integer updateCount = 0;
        String requestedOrgId;
        protected override List<Security_Source_Org__c> queryLocalSourceOrg(
            String orgId
        ) {
            queryCount++;
            requestedOrgId = orgId;
            if (throwOnQuery)
                throw new SourceOrgGatewayTestException(
                    'Source query ' + SecurityIpTestInputs.pair()
                );
            return rows;
        }
        protected override SecuritySourceOrgService.SourceOrgInsertOutcome insertLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            insertCount++;
            return outcome;
        }
        protected override void updateLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            updateCount++;
            if (throwTypedFailure)
                throw new SecuritySourceOrgService.SecuritySourceOrgServiceException(
                    'The local Security Observatory source scope could not be prepared safely.'
                );
            if (throwOnUpdate)
                throw new SourceOrgGatewayTestException(
                    'Source update ' + SecurityIpTestInputs.pair()
                );
        }
    }
    @IsTest
    static void firstRegistrationCapturesRawContextOnceWithoutCapacityInference() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcctx'
        );

        System.runAs(adminUser) {
            StubOrganizationContextProvider stubProvider = new StubOrganizationContextProvider(
                false,
                '  Developer Edition  '
            );
            SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;

            try {
                SecuritySourceOrgService.cachedLocalSourceOrg = null;
                SecuritySourceOrgService.cachedOrganizationContext = null;
                SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
                SecuritySourceOrgService.organizationContextProvider = stubProvider;

                Security_Source_Org__c firstResult = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
                Security_Source_Org__c secondResult = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();

                System.assertEquals(firstResult.Id, secondResult.Id);
                System.assertEquals('Production', firstResult.Org_Type__c);
                System.assertEquals(
                    'Developer Edition',
                    firstResult.Raw_Organization_Type__c
                );
                System.assertEquals(
                    null,
                    firstResult.Data_Storage_Max_MB__c,
                    'Descriptive OrganizationType must not infer capacity.'
                );
                System.assertEquals(
                    1,
                    stubProvider.loadCount,
                    'First registration must capture Organization context once.'
                );

                Security_Source_Org__c storedResult = [
                    SELECT
                        Org_Type__c,
                        Raw_Organization_Type__c,
                        Data_Storage_Max_MB__c
                    FROM Security_Source_Org__c
                    WHERE Id = :firstResult.Id
                ];
                System.assertEquals(
                    'Developer Edition',
                    storedResult.Raw_Organization_Type__c
                );
                System.assertEquals(null, storedResult.Data_Storage_Max_MB__c);
            } finally {
                SecuritySourceOrgService.organizationContextProvider = originalProvider;
                SecuritySourceOrgService.cachedLocalSourceOrg = null;
                SecuritySourceOrgService.cachedOrganizationContext = null;
                SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
            }
        }
    }

    @IsTest
    static void retainedContextAvoidsOrganizationQueryOnOrdinaryUse() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcnoq'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c existingSourceOrg = new Security_Source_Org__c(
                Name = 'Existing Context',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Alias__c = 'Existing Context',
                Org_Type__c = 'Production',
                Raw_Organization_Type__c = 'Developer Edition',
                Is_Local__c = true,
                Is_Active__c = true,
                Last_Seen_At__c = System.now()
            );
            Database.insert(existingSourceOrg, AccessLevel.SYSTEM_MODE);

            StubOrganizationContextProvider stubProvider = new StubOrganizationContextProvider(
                false,
                'Must Not Be Queried'
            );
            SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;

            try {
                SecuritySourceOrgService.cachedLocalSourceOrg = null;
                SecuritySourceOrgService.cachedOrganizationContext = null;
                SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
                SecuritySourceOrgService.organizationContextProvider = stubProvider;

                SecuritySourceOrgService.OrganizationContext context = SecuritySourceOrgService.getCurrentOrganizationContext();
                Security_Source_Org__c ordinaryResult = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();

                System.assertEquals(false, context.isSandbox);
                System.assertEquals(
                    'Developer Edition',
                    context.rawOrganizationType
                );
                System.assertEquals(existingSourceOrg.Id, ordinaryResult.Id);
                System.assertEquals(
                    0,
                    stubProvider.loadCount,
                    'Populated retained context must prevent an Organization query.'
                );
            } finally {
                SecuritySourceOrgService.organizationContextProvider = originalProvider;
                SecuritySourceOrgService.cachedLocalSourceOrg = null;
                SecuritySourceOrgService.cachedOrganizationContext = null;
                SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
            }
        }
    }

    @IsTest
    static void legacyMissingContextBackfillsIdempotently() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcleg'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c legacySourceOrg = new Security_Source_Org__c(
                Name = 'Legacy Context',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Alias__c = 'Legacy Context',
                Org_Type__c = 'Production',
                Is_Local__c = true,
                Is_Active__c = true,
                Last_Seen_At__c = System.now()
            );
            Database.insert(legacySourceOrg, AccessLevel.SYSTEM_MODE);

            StubOrganizationContextProvider stubProvider = new StubOrganizationContextProvider(
                false,
                'Enterprise Edition'
            );
            SecuritySourceOrgService.OrganizationContextProvider originalProvider = SecuritySourceOrgService.organizationContextProvider;

            try {
                SecuritySourceOrgService.cachedLocalSourceOrg = null;
                SecuritySourceOrgService.cachedOrganizationContext = null;
                SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
                SecuritySourceOrgService.organizationContextProvider = stubProvider;

                Security_Source_Org__c firstResult = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
                Security_Source_Org__c secondResult = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();

                System.assertEquals(legacySourceOrg.Id, firstResult.Id);
                System.assertEquals(firstResult.Id, secondResult.Id);
                System.assertEquals(
                    'Enterprise Edition',
                    firstResult.Raw_Organization_Type__c
                );
                System.assertEquals(1, stubProvider.loadCount);
                System.assertEquals(
                    'Enterprise Edition',
                    [
                        SELECT Raw_Organization_Type__c
                        FROM Security_Source_Org__c
                        WHERE Id = :legacySourceOrg.Id
                    ]
                    .Raw_Organization_Type__c
                );
            } finally {
                SecuritySourceOrgService.organizationContextProvider = originalProvider;
                SecuritySourceOrgService.cachedLocalSourceOrg = null;
                SecuritySourceOrgService.cachedOrganizationContext = null;
                SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
            }
        }
    }

    @IsTest
    static void validStorageMaxRefreshesOnlyTheLocalDurableField() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcmax'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c existingSourceOrg = new Security_Source_Org__c(
                Name = 'Capacity Context',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Alias__c = 'Capacity Context',
                Org_Type__c = 'Production',
                Raw_Organization_Type__c = 'Developer Edition',
                Data_Storage_Max_MB__c = 5,
                Is_Local__c = true,
                Is_Active__c = true,
                Last_Seen_At__c = System.now()
            );
            Database.insert(existingSourceOrg, AccessLevel.SYSTEM_MODE);
            SecuritySourceOrgService.cachedLocalSourceOrg = null;
            SecuritySourceOrgService.cachedOrganizationContext = null;
            SecuritySourceOrgService.cachedOrganizationContextOrgId = null;

            RecordingSourceOrgDataGateway recordingGateway = new RecordingSourceOrgDataGateway();
            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;

            try {
                SecuritySourceOrgService.sourceOrgDataGateway = recordingGateway;

                SecuritySourceOrgService.retainDataStorageMaxMb(5);
                SecuritySourceOrgService.retainDataStorageMaxMb(10);
                SecuritySourceOrgService.retainDataStorageMaxMb(10);

                System.assertEquals(
                    1,
                    recordingGateway.updateCount,
                    'Only a changed validated Max should produce an update.'
                );
                System.assertEquals(
                    existingSourceOrg.Id,
                    recordingGateway.lastUpdatedSourceOrg.Id,
                    'The update must be bounded to the current local row.'
                );
                System.assertEquals(
                    10,
                    recordingGateway.lastUpdatedSourceOrg.Data_Storage_Max_MB__c
                );

                Security_Source_Org__c storedResult = [
                    SELECT Raw_Organization_Type__c, Data_Storage_Max_MB__c
                    FROM Security_Source_Org__c
                    WHERE Id = :existingSourceOrg.Id
                ];
                System.assertEquals(
                    'Developer Edition',
                    storedResult.Raw_Organization_Type__c,
                    'Edition context must not be rewritten by capacity refresh.'
                );
                System.assertEquals(10, storedResult.Data_Storage_Max_MB__c);
                System.assertEquals(
                    false,
                    Schema.SObjectType.Security_Source_Org__c.fields.getMap()
                        .containsKey('Data_Storage_Remaining_MB__c'),
                    'Transient Remaining must have no durable source-org field.'
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
                SecuritySourceOrgService.cachedLocalSourceOrg = null;
                SecuritySourceOrgService.cachedOrganizationContext = null;
                SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
            }
        }
    }

    @IsTest
    static void getOrCreateLocalSourceOrgCreatesAndReusesOneRecord() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcadm'
        );

        System.runAs(adminUser) {
            Test.startTest();
            Id firstSourceOrgId = SecuritySourceOrgService.getOrCreateLocalSourceOrg();
            Id secondSourceOrgId = SecuritySourceOrgService.getOrCreateLocalSourceOrg();
            Test.stopTest();

            System.assertEquals(
                firstSourceOrgId,
                secondSourceOrgId,
                'Repeated local resolution should reuse the same source org.'
            );

            List<Security_Source_Org__c> sourceOrgs = [
                SELECT
                    Id,
                    Name,
                    Org_Id__c,
                    Org_Alias__c,
                    Org_Type__c,
                    Is_Local__c,
                    Is_Active__c,
                    Last_Seen_At__c,
                    Notes__c
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :UserInfo.getOrganizationId()
            ];

            System.assertEquals(
                1,
                sourceOrgs.size(),
                'Only one local source org should exist for the org id.'
            );
            System.assertEquals(firstSourceOrgId, sourceOrgs[0].Id);
            System.assertEquals(
                UserInfo.getOrganizationId(),
                sourceOrgs[0].Org_Id__c
            );
            System.assertEquals('LocalSourceOrg/build2', sourceOrgs[0].Name);
            System.assertEquals(
                'LocalSourceOrg/build2',
                sourceOrgs[0].Org_Alias__c
            );
            System.assert(
                new Set<String>{ 'Sandbox', 'Production', 'Unknown' }
                    .contains(sourceOrgs[0].Org_Type__c)
            );
            System.assertEquals(true, sourceOrgs[0].Is_Local__c);
            System.assertEquals(true, sourceOrgs[0].Is_Active__c);
            System.assertNotEquals(null, sourceOrgs[0].Last_Seen_At__c);
            System.assertEquals(
                null,
                sourceOrgs[0].Notes__c,
                'No free-form sensitive notes should be stored by default.'
            );
        }
    }

    @IsTest
    static void getOrCreateLocalSourceOrgReusesExistingRecord() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c existingSourceOrg = new Security_Source_Org__c();
            existingSourceOrg.Name = 'Existing Safe Alias';
            existingSourceOrg.Org_Id__c = UserInfo.getOrganizationId();
            existingSourceOrg.Org_Alias__c = 'Existing Safe Alias';
            existingSourceOrg.Org_Type__c = 'Sandbox';
            existingSourceOrg.Is_Local__c = true;
            existingSourceOrg.Is_Active__c = true;
            existingSourceOrg.Last_Seen_At__c = System.now();
            Database.insert(existingSourceOrg, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            Id resolvedSourceOrgId = SecuritySourceOrgService.getOrCreateLocalSourceOrg();
            Test.stopTest();

            System.assertEquals(
                existingSourceOrg.Id,
                resolvedSourceOrgId,
                'Existing local source org should be reused.'
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Source_Org__c
                    WHERE Org_Id__c = :UserInfo.getOrganizationId()
                ]
            );
        }
    }

    @IsTest
    static void getOrCreateLocalSourceOrgRepairsIncompleteExistingRecord() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcadm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c staleSourceOrg = new Security_Source_Org__c();
            staleSourceOrg.Name = 'Stale Local Source';
            staleSourceOrg.Org_Id__c = UserInfo.getOrganizationId();
            staleSourceOrg.Is_Local__c = false;
            staleSourceOrg.Is_Active__c = false;
            staleSourceOrg.Last_Seen_At__c = System.now().addDays(-2);
            Database.insert(staleSourceOrg, AccessLevel.SYSTEM_MODE);
            Test.startTest();
            Security_Source_Org__c resolvedSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();
            Test.stopTest();

            System.assertEquals(staleSourceOrg.Id, resolvedSourceOrg.Id);
            System.assertEquals(
                'LocalSourceOrg/build2',
                resolvedSourceOrg.Org_Alias__c
            );
            System.assert(
                new Set<String>{ 'Sandbox', 'Production', 'Unknown' }
                    .contains(resolvedSourceOrg.Org_Type__c)
            );
            System.assertEquals(true, resolvedSourceOrg.Is_Local__c);
            System.assertEquals(true, resolvedSourceOrg.Is_Active__c);
            System.assertEquals(
                Date.today(),
                resolvedSourceOrg.Last_Seen_At__c.date()
            );

            Security_Source_Org__c storedSourceOrg = [
                SELECT
                    Org_Alias__c,
                    Org_Type__c,
                    Is_Local__c,
                    Is_Active__c,
                    Last_Seen_At__c
                FROM Security_Source_Org__c
                WHERE Id = :staleSourceOrg.Id
                LIMIT 1
            ];

            System.assertEquals(
                'LocalSourceOrg/build2',
                storedSourceOrg.Org_Alias__c
            );
            System.assert(
                new Set<String>{ 'Sandbox', 'Production', 'Unknown' }
                    .contains(storedSourceOrg.Org_Type__c)
            );
            System.assertEquals(true, storedSourceOrg.Is_Local__c);
            System.assertEquals(true, storedSourceOrg.Is_Active__c);
            System.assertEquals(
                Date.today(),
                storedSourceOrg.Last_Seen_At__c.date()
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Source_Org__c
                    WHERE Org_Id__c = :UserInfo.getOrganizationId()
                ]
            );
        }
    }

    @IsTest
    static void lockedScanStartEntryBypassesCacheWithoutUnneededUpdate() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srclock'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c existingSourceOrg = new Security_Source_Org__c(
                Name = 'Existing Safe Alias',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Alias__c = 'Existing Safe Alias',
                Org_Type__c = 'Sandbox',
                Raw_Organization_Type__c = 'Enterprise Edition',
                Is_Local__c = true,
                Is_Active__c = true,
                Last_Seen_At__c = Datetime.newInstanceGmt(
                    Date.today(),
                    Time.newInstance(12, 0, 0, 0)
                )
            );
            Database.insert(existingSourceOrg, AccessLevel.SYSTEM_MODE);
            SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();

            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            RecordingSourceOrgDataGateway recordingGateway = new RecordingSourceOrgDataGateway();

            try {
                SecuritySourceOrgService.sourceOrgDataGateway = recordingGateway;

                Test.startTest();
                Security_Source_Org__c lockedSourceOrg = SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();
                Test.stopTest();

                System.assertEquals(existingSourceOrg.Id, lockedSourceOrg.Id);
                System.assertEquals(1, recordingGateway.lockedQueryCount);
                System.assertEquals(
                    0,
                    recordingGateway.updateCount,
                    'A current row must not receive an unnecessary refresh.'
                );
                System.assertEquals(
                    new List<String>{ 'locked_query' },
                    recordingGateway.callOrder,
                    'The transaction cache must not bypass the real lock query.'
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void lockedScanStartEntryNormalisesOnlyAfterLock() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcnorm'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c staleSourceOrg = new Security_Source_Org__c(
                Name = 'Stale Local Source',
                Org_Id__c = UserInfo.getOrganizationId(),
                Is_Local__c = false,
                Is_Active__c = false,
                Last_Seen_At__c = System.now().addDays(-2)
            );
            Database.insert(staleSourceOrg, AccessLevel.SYSTEM_MODE);

            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            RecordingSourceOrgDataGateway recordingGateway = new RecordingSourceOrgDataGateway();
            recordingGateway.blankOrgTypeAfterQuery = true;

            try {
                SecuritySourceOrgService.sourceOrgDataGateway = recordingGateway;

                Security_Source_Org__c lockedSourceOrg = SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();

                System.assertEquals(staleSourceOrg.Id, lockedSourceOrg.Id);
                System.assertEquals(
                    new List<String>{ 'locked_query', 'update' },
                    recordingGateway.callOrder,
                    'Normalisation must occur only after the row is locked.'
                );
                System.assertEquals(
                    'LocalSourceOrg/build2',
                    lockedSourceOrg.Org_Alias__c
                );
                System.assertEquals(true, lockedSourceOrg.Is_Local__c);
                System.assertEquals(true, lockedSourceOrg.Is_Active__c);
                System.assert(
                    new Set<String>{ 'Sandbox', 'Production' }
                        .contains(lockedSourceOrg.Org_Type__c)
                );
                System.assertEquals(
                    Date.today(),
                    lockedSourceOrg.Last_Seen_At__c.date()
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void lockedScanStartEntryCreatesThenConfirmsOneServerDerivedRow() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcclean'
        );

        System.runAs(adminUser) {
            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            RecordingSourceOrgDataGateway recordingGateway = new RecordingSourceOrgDataGateway();

            try {
                SecuritySourceOrgService.sourceOrgDataGateway = recordingGateway;

                Security_Source_Org__c lockedSourceOrg = SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();

                System.assert(recordingGateway.callOrder.size() >= 3);
                System.assertEquals(
                    'locked_query',
                    recordingGateway.callOrder[0]
                );
                System.assertEquals('insert', recordingGateway.callOrder[1]);
                System.assertEquals(
                    'locked_query',
                    recordingGateway.callOrder[2],
                    'A clean first call must confirm the inserted row through the locked query path.'
                );
                System.assertEquals(
                    UserInfo.getOrganizationId(),
                    recordingGateway.insertedOrgId
                );
                System.assertEquals(
                    UserInfo.getOrganizationId(),
                    lockedSourceOrg.Org_Id__c
                );
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    ]
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void duplicateFirstInsertRaceRequeriesAndLocksOnce() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcdupe'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c authoritativeSourceOrg = new Security_Source_Org__c(
                Name = 'Authoritative Source',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Alias__c = 'Authoritative Source',
                Org_Type__c = 'Sandbox',
                Is_Local__c = true,
                Is_Active__c = true,
                Last_Seen_At__c = Datetime.newInstanceGmt(
                    Date.today(),
                    Time.newInstance(12, 0, 0, 0)
                )
            );
            Database.insert(authoritativeSourceOrg, AccessLevel.SYSTEM_MODE);
            SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();

            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            DuplicateRaceSourceOrgDataGateway duplicateGateway = new DuplicateRaceSourceOrgDataGateway();

            try {
                SecuritySourceOrgService.sourceOrgDataGateway = duplicateGateway;

                Security_Source_Org__c lockedSourceOrg = SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();

                System.assertEquals(
                    authoritativeSourceOrg.Id,
                    lockedSourceOrg.Id
                );
                System.assertEquals(2, duplicateGateway.lockedQueryCount);
                System.assertEquals(1, duplicateGateway.insertCount);
                System.assertEquals(
                    UserInfo.getOrganizationId(),
                    duplicateGateway.insertedOrgId
                );
                System.assertEquals(
                    null,
                    SecuritySourceOrgService.cachedLocalSourceOrg,
                    'Duplicate recovery must clear the unsafe cached candidate.'
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void realDuplicateDmlIsClassifiedAndServiceUsesWinner() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcreal'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c authoritativeSourceOrg = new Security_Source_Org__c(
                Name = 'Authoritative Real DML Source',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Alias__c = 'Authoritative Real DML Source',
                Org_Type__c = 'Sandbox',
                Is_Local__c = true,
                Is_Active__c = true,
                Last_Seen_At__c = Datetime.newInstanceGmt(
                    Date.today(),
                    Time.newInstance(12, 0, 0, 0)
                )
            );
            Database.insert(authoritativeSourceOrg, AccessLevel.SYSTEM_MODE);

            Database.SaveResult duplicateResult = Database.insert(
                new Security_Source_Org__c(
                    Name = 'Losing Real DML Source',
                    Org_Id__c = UserInfo.getOrganizationId()
                ),
                false,
                AccessLevel.SYSTEM_MODE
            );

            System.assertEquals(
                false,
                duplicateResult.isSuccess(),
                'Partial-success DML must return a failed SaveResult.'
            );
            System.assertEquals(1, duplicateResult.getErrors().size());
            System.assertEquals(
                StatusCode.DUPLICATE_VALUE,
                duplicateResult.getErrors()[0].getStatusCode(),
                'The unique Org_Id__c constraint must produce DUPLICATE_VALUE.'
            );
            System.assertEquals(
                true,
                SecuritySourceOrgService.isDuplicateValueFailure(
                    duplicateResult
                ),
                'The production classifier must use the typed database status.'
            );

            Database.SaveResult nonDuplicateResult = Database.insert(
                new Security_Source_Org__c(
                    Name = 'Rejected Non-Duplicate Source',
                    Org_Id__c = 'NON_DUPLICATE_TESTX'
                ),
                false,
                AccessLevel.SYSTEM_MODE
            );

            System.assertEquals(false, nonDuplicateResult.isSuccess());
            System.assertNotEquals(0, nonDuplicateResult.getErrors().size());
            System.assertNotEquals(
                StatusCode.DUPLICATE_VALUE,
                nonDuplicateResult.getErrors()[0].getStatusCode()
            );
            System.assertEquals(
                false,
                SecuritySourceOrgService.isDuplicateValueFailure(
                    nonDuplicateResult
                ),
                'A genuine non-duplicate database failure must not be misclassified.'
            );

            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            RealDuplicateRaceSourceOrgDataGateway duplicateGateway = new RealDuplicateRaceSourceOrgDataGateway();

            try {
                SecuritySourceOrgService.sourceOrgDataGateway = duplicateGateway;

                Test.startTest();
                Security_Source_Org__c lockedSourceOrg = SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();
                Test.stopTest();

                System.assertEquals(
                    authoritativeSourceOrg.Id,
                    lockedSourceOrg.Id,
                    'The service must re-query and lock the unique-key winner.'
                );
                System.assertEquals(2, duplicateGateway.lockedQueryCount);
                System.assertEquals(
                    1,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    ],
                    'The losing partial-success insert must not create a second row.'
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void ordinaryLookupRecoversOneDuplicateInsertRace() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcordp'
        );

        System.runAs(adminUser) {
            Security_Source_Org__c authoritativeSourceOrg = new Security_Source_Org__c(
                Name = 'Authoritative Ordinary Source',
                Org_Id__c = UserInfo.getOrganizationId(),
                Org_Alias__c = 'Authoritative Ordinary Source',
                Org_Type__c = 'Sandbox',
                Is_Local__c = true,
                Is_Active__c = true,
                Last_Seen_At__c = Datetime.newInstanceGmt(
                    Date.today(),
                    Time.newInstance(12, 0, 0, 0)
                )
            );
            Database.insert(authoritativeSourceOrg, AccessLevel.SYSTEM_MODE);

            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;
            OrdinaryDuplicateRaceSourceOrgDataGateway duplicateGateway = new OrdinaryDuplicateRaceSourceOrgDataGateway();

            try {
                SecuritySourceOrgService.sourceOrgDataGateway = duplicateGateway;

                Security_Source_Org__c resolvedSourceOrg = SecuritySourceOrgService.getOrCreateLocalSourceOrgRecord();

                System.assertEquals(
                    authoritativeSourceOrg.Id,
                    resolvedSourceOrg.Id
                );
                System.assertEquals(2, duplicateGateway.queryCount);
                System.assertEquals(1, duplicateGateway.insertCount);
                System.assertEquals(
                    UserInfo.getOrganizationId(),
                    duplicateGateway.insertedOrgId
                );
                System.assertEquals(
                    authoritativeSourceOrg.Id,
                    SecuritySourceOrgService.cachedLocalSourceOrg.Id
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void duplicateRecoveryIsBoundedAndOtherInsertFailuresStaySafe() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcfail'
        );

        System.runAs(adminUser) {
            SecuritySourceOrgService.SourceOrgDataGateway originalGateway = SecuritySourceOrgService.sourceOrgDataGateway;

            try {
                MissingDuplicateSourceOrgDataGateway duplicateGateway = new MissingDuplicateSourceOrgDataGateway();
                SecuritySourceOrgService.sourceOrgDataGateway = duplicateGateway;
                String duplicateFailureMessage = null;

                try {
                    SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();
                    System.assert(
                        false,
                        'Expected bounded duplicate recovery to fail closed.'
                    );
                } catch (SecuritySourceOrgService.SecuritySourceOrgServiceException ex) {
                    duplicateFailureMessage = ex.getMessage();
                }

                System.assertEquals(2, duplicateGateway.lockedQueryCount);
                System.assertEquals(1, duplicateGateway.insertCount);
                assertSafePreparationFailure(duplicateFailureMessage);

                RejectedInsertSourceOrgDataGateway rejectedGateway = new RejectedInsertSourceOrgDataGateway();
                SecuritySourceOrgService.sourceOrgDataGateway = rejectedGateway;
                String rejectedFailureMessage = null;

                try {
                    SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();
                    System.assert(
                        false,
                        'Expected the non-duplicate insert failure to propagate safely.'
                    );
                } catch (SecuritySourceOrgService.SecuritySourceOrgServiceException ex) {
                    rejectedFailureMessage = ex.getMessage();
                }

                System.assertEquals(1, rejectedGateway.lockedQueryCount);
                System.assertEquals(1, rejectedGateway.insertCount);
                assertSafePreparationFailure(rejectedFailureMessage);

                ThrowingLockedQuerySourceOrgDataGateway throwingGateway = new ThrowingLockedQuerySourceOrgDataGateway();
                SecuritySourceOrgService.sourceOrgDataGateway = throwingGateway;
                String queryFailureMessage = null;

                try {
                    SecuritySourceOrgService.getOrCreateAndLockLocalSourceOrgForScanStart();
                    System.assert(
                        false,
                        'Expected an unexpected locked-query failure to be sanitised.'
                    );
                } catch (SecuritySourceOrgService.SecuritySourceOrgServiceException ex) {
                    queryFailureMessage = ex.getMessage();
                }

                System.assertEquals(1, throwingGateway.lockedQueryCount);
                assertSafePreparationFailure(queryFailureMessage);
                System.assert(
                    !queryFailureMessage.contains('raw locked query detail')
                );
            } finally {
                SecuritySourceOrgService.sourceOrgDataGateway = originalGateway;
            }
        }
    }

    @IsTest
    static void scanInsertPopulatesLocalSourceOrgContext() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcadm'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = buildScan('SEC-SOURCE-SCAN');
            scan.SourceOrgId__c = null;
            scan.SourceOrgName__c = null;

            Test.startTest();
            Database.insert(scan, AccessLevel.SYSTEM_MODE);
            Test.stopTest();

            Security_Scan__c insertedScan = [
                SELECT Source_Org__c, SourceOrgId__c, SourceOrgName__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                LIMIT 1
            ];

            System.assertNotEquals(
                null,
                insertedScan.Source_Org__c,
                'New scans should carry source org lookup context.'
            );
            System.assertEquals(
                UserInfo.getOrganizationId(),
                insertedScan.SourceOrgId__c
            );
            System.assertEquals(
                'LocalSourceOrg/build2',
                insertedScan.SourceOrgName__c
            );
        }
    }

    @IsTest
    static void outputRecordsInheritSourceOrgContext() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcadm'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = buildScan('SEC-SOURCE-OUTPUT');
            Database.insert(scan, AccessLevel.SYSTEM_MODE);
            Security_Scan__c insertedScan = [
                SELECT Source_Org__c
                FROM Security_Scan__c
                WHERE Id = :scan.Id
                LIMIT 1
            ];

            Security_Asset__c asset = buildAsset(
                'Source Context Asset',
                'SourceContext:001'
            );
            Database.insert(asset, AccessLevel.SYSTEM_MODE);
            Security_Metric__c metric = buildMetric(scan.Id);
            Security_Finding__c finding = buildFinding(scan.Id, asset.Id);
            Security_Scan_Detail__c detail = buildDetail(scan.Id);
            Security_Asset_Snapshot__c snapshot = buildSnapshot(
                scan.Id,
                asset.Id
            );
            Security_Asset_Usage__c usage = buildUsage(scan.Id, asset.Id);
            Security_Asset_Source__c source = buildAssetSource(asset.Id);

            Test.startTest();
            Database.insert(metric, AccessLevel.SYSTEM_MODE);
            Database.insert(finding, AccessLevel.SYSTEM_MODE);
            Database.insert(detail, AccessLevel.SYSTEM_MODE);
            Database.insert(snapshot, AccessLevel.SYSTEM_MODE);
            Database.insert(usage, AccessLevel.SYSTEM_MODE);
            Database.insert(source, AccessLevel.SYSTEM_MODE);
            Test.stopTest();

            System.assertEquals(
                insertedScan.Source_Org__c,
                [
                    SELECT Source_Org__c
                    FROM Security_Asset__c
                    WHERE Id = :asset.Id
                    LIMIT 1
                ]
                .Source_Org__c
            );
            System.assertEquals(
                insertedScan.Source_Org__c,
                [
                    SELECT Source_Org__c
                    FROM Security_Metric__c
                    WHERE Id = :metric.Id
                    LIMIT 1
                ]
                .Source_Org__c
            );
            System.assertEquals(
                insertedScan.Source_Org__c,
                [
                    SELECT Source_Org__c
                    FROM Security_Finding__c
                    WHERE Id = :finding.Id
                    LIMIT 1
                ]
                .Source_Org__c
            );
            System.assertEquals(
                insertedScan.Source_Org__c,
                [
                    SELECT Source_Org__c
                    FROM Security_Scan_Detail__c
                    WHERE Id = :detail.Id
                    LIMIT 1
                ]
                .Source_Org__c
            );
            System.assertEquals(
                insertedScan.Source_Org__c,
                [
                    SELECT Source_Org__c
                    FROM Security_Asset_Snapshot__c
                    WHERE Id = :snapshot.Id
                    LIMIT 1
                ]
                .Source_Org__c
            );
            System.assertEquals(
                insertedScan.Source_Org__c,
                [
                    SELECT Source_Org__c
                    FROM Security_Asset_Usage__c
                    WHERE Id = :usage.Id
                    LIMIT 1
                ]
                .Source_Org__c
            );
            System.assertEquals(
                insertedScan.Source_Org__c,
                [
                    SELECT Source_Org__c
                    FROM Security_Asset_Source__c
                    WHERE Id = :source.Id
                    LIMIT 1
                ]
                .Source_Org__c
            );
        }
    }

    @IsTest
    static void populateHelpersHandleFallbacksAndRemoteSourceOrgSafety() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'srcadm'
        );

        System.runAs(adminUser) {
            Id localSourceOrgId = SecuritySourceOrgService.getOrCreateLocalSourceOrg();

            SecuritySourceOrgService.populateScanSourceOrg(null);
            SecuritySourceOrgService.populateScanSourceOrg(
                new List<Security_Scan__c>()
            );
            SecuritySourceOrgService.populateScanOutputSourceOrg(
                null,
                'SecurityScan__c'
            );
            SecuritySourceOrgService.populateScanOutputSourceOrg(
                new List<SObject>(),
                'SecurityScan__c'
            );
            SecuritySourceOrgService.populateScanOutputSourceOrg(
                new List<SObject>{ new Security_Metric__c() },
                null
            );
            SecuritySourceOrgService.populateLocalSourceOrg(null);
            SecuritySourceOrgService.populateLocalSourceOrg(
                new List<SObject>()
            );
            SecuritySourceOrgService.populateAssetSourceOrg(null);
            SecuritySourceOrgService.populateAssetSourceOrg(
                new List<Security_Asset_Source__c>()
            );

            Security_Scan__c alreadyScopedScan = buildScan('SEC-SOURCE-NOOP');
            alreadyScopedScan.Source_Org__c = localSourceOrgId;
            SecuritySourceOrgService.populateScanSourceOrg(
                new List<Security_Scan__c>{ alreadyScopedScan }
            );
            System.assertEquals(
                localSourceOrgId,
                alreadyScopedScan.Source_Org__c
            );
            System.assertEquals(
                UserInfo.getOrganizationId(),
                alreadyScopedScan.SourceOrgId__c
            );
            System.assertEquals('Test Org', alreadyScopedScan.SourceOrgName__c);

            Security_Scan__c needsNameScan = buildScan('SEC-SOURCE-PARTIAL');
            needsNameScan.Source_Org__c = localSourceOrgId;
            needsNameScan.SourceOrgName__c = null;
            SecuritySourceOrgService.populateScanSourceOrg(
                new List<Security_Scan__c>{ null, needsNameScan }
            );
            System.assertEquals(localSourceOrgId, needsNameScan.Source_Org__c);
            System.assertEquals(
                'LocalSourceOrg/build2',
                needsNameScan.SourceOrgName__c
            );

            Security_Metric__c noScanMetric = buildMetric(null);
            SecuritySourceOrgService.populateScanOutputSourceOrg(
                new List<SObject>{ noScanMetric },
                'SecurityScan__c'
            );
            System.assertEquals(null, noScanMetric.Source_Org__c);

            Security_Metric__c presetMetric = buildMetric(null);
            presetMetric.Source_Org__c = localSourceOrgId;
            Security_Metric__c missingScanMetric = buildMetric(null);
            Security_Scan__c missingScan = buildScan('SEC-SOURCE-MISSING');
            Database.insert(missingScan, AccessLevel.SYSTEM_MODE);
            Id missingScanId = missingScan.Id;
            Database.delete(missingScan, AccessLevel.SYSTEM_MODE);
            missingScanMetric.SecurityScan__c = missingScanId;

            SecuritySourceOrgService.populateScanOutputSourceOrg(
                new List<SObject>{
                    presetMetric,
                    missingScanMetric,
                    new Security_Metric__c()
                },
                'SecurityScan__c'
            );

            System.assertEquals(localSourceOrgId, presetMetric.Source_Org__c);
            System.assertEquals(
                localSourceOrgId,
                missingScanMetric.Source_Org__c
            );

            Security_Metric__c localMetric = buildMetric(null);
            Security_Metric__c alreadyLocalMetric = buildMetric(null);
            alreadyLocalMetric.Source_Org__c = localSourceOrgId;
            SecuritySourceOrgService.populateLocalSourceOrg(
                new List<SObject>{ null, localMetric, alreadyLocalMetric }
            );
            System.assertEquals(localSourceOrgId, localMetric.Source_Org__c);
            System.assertEquals(
                localSourceOrgId,
                alreadyLocalMetric.Source_Org__c
            );

            Security_Asset_Source__c localBlankSource = buildAssetSource(null);
            localBlankSource.SourceOrgId__c = null;
            Security_Asset_Source__c localExplicitSource = buildAssetSource(
                null
            );
            Security_Asset_Source__c remoteSource = buildAssetSource(null);
            remoteSource.SourceOrgId__c = 'ORG_TEST_0018';
            Security_Asset_Source__c alreadyScopedSource = buildAssetSource(
                null
            );
            alreadyScopedSource.Source_Org__c = localSourceOrgId;

            SecuritySourceOrgService.populateAssetSourceOrg(
                new List<Security_Asset_Source__c>{
                    null,
                    localBlankSource,
                    localExplicitSource,
                    remoteSource,
                    alreadyScopedSource
                }
            );

            System.assertEquals(
                localSourceOrgId,
                localBlankSource.Source_Org__c
            );
            System.assertEquals(
                localSourceOrgId,
                localExplicitSource.Source_Org__c
            );
            System.assertEquals(null, remoteSource.Source_Org__c);
            System.assertEquals(
                localSourceOrgId,
                alreadyScopedSource.Source_Org__c
            );
        }
    }

    private static void assertSafePreparationFailure(String message) {
        System.assertEquals(
            'The local Security Observatory source scope could not be prepared safely.',
            message
        );
        System.assert(!message.contains(UserInfo.getOrganizationId()));
        System.assert(!message.toLowerCase().contains('duplicate_value'));
        System.assert(!message.toLowerCase().contains('raw dml'));
    }

    private class RecordingSourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        Integer lockedQueryCount = 0;
        Integer insertCount = 0;
        Integer updateCount = 0;
        String insertedOrgId;
        List<String> callOrder = new List<String>();
        Boolean blankOrgTypeAfterQuery = false;
        Security_Source_Org__c lastUpdatedSourceOrg;

        protected override List<Security_Source_Org__c> queryAndLockLocalSourceOrg(
            String orgId
        ) {
            lockedQueryCount++;
            callOrder.add('locked_query');
            List<Security_Source_Org__c> sourceOrgs = super.queryAndLockLocalSourceOrg(
                orgId
            );

            if (blankOrgTypeAfterQuery && !sourceOrgs.isEmpty()) {
                sourceOrgs[0].Org_Type__c = null;
            }

            return sourceOrgs;
        }

        protected override SecuritySourceOrgService.SourceOrgInsertOutcome insertLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            insertCount++;
            insertedOrgId = sourceOrg.Org_Id__c;
            callOrder.add('insert');
            return super.insertLocalSourceOrg(sourceOrg);
        }

        protected override void updateLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            updateCount++;
            lastUpdatedSourceOrg = sourceOrg;
            callOrder.add('update');
            super.updateLocalSourceOrg(sourceOrg);
        }
    }

    private class StubOrganizationContextProvider extends SecuritySourceOrgService.OrganizationContextProvider {
        private Boolean isSandbox;
        private String organizationType;
        Integer loadCount = 0;

        StubOrganizationContextProvider(
            Boolean isSandbox,
            String organizationType
        ) {
            this.isSandbox = isSandbox;
            this.organizationType = organizationType;
        }

        protected override SecuritySourceOrgService.OrganizationContext loadCurrentOrganization() {
            loadCount++;
            return new SecuritySourceOrgService.OrganizationContext(
                isSandbox,
                organizationType
            );
        }
    }

    private class DuplicateRaceSourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        Integer lockedQueryCount = 0;
        Integer insertCount = 0;
        String insertedOrgId;

        protected override List<Security_Source_Org__c> queryAndLockLocalSourceOrg(
            String orgId
        ) {
            lockedQueryCount++;

            if (lockedQueryCount == 1) {
                return new List<Security_Source_Org__c>();
            }

            return super.queryAndLockLocalSourceOrg(orgId);
        }

        protected override SecuritySourceOrgService.SourceOrgInsertOutcome insertLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            insertCount++;
            insertedOrgId = sourceOrg.Org_Id__c;
            SecuritySourceOrgService.SourceOrgInsertOutcome outcome = new SecuritySourceOrgService.SourceOrgInsertOutcome();
            outcome.duplicateValue = true;
            return outcome;
        }
    }

    private class RealDuplicateRaceSourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        Integer lockedQueryCount = 0;

        protected override List<Security_Source_Org__c> queryAndLockLocalSourceOrg(
            String orgId
        ) {
            lockedQueryCount++;

            if (lockedQueryCount == 1) {
                return new List<Security_Source_Org__c>();
            }

            return super.queryAndLockLocalSourceOrg(orgId);
        }
    }

    private class OrdinaryDuplicateRaceSourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        Integer queryCount = 0;
        Integer insertCount = 0;
        String insertedOrgId;

        protected override List<Security_Source_Org__c> queryLocalSourceOrg(
            String orgId
        ) {
            queryCount++;

            if (queryCount == 1) {
                return new List<Security_Source_Org__c>();
            }

            return super.queryLocalSourceOrg(orgId);
        }

        protected override SecuritySourceOrgService.SourceOrgInsertOutcome insertLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            insertCount++;
            insertedOrgId = sourceOrg.Org_Id__c;
            SecuritySourceOrgService.SourceOrgInsertOutcome outcome = new SecuritySourceOrgService.SourceOrgInsertOutcome();
            outcome.duplicateValue = true;
            return outcome;
        }
    }

    private class MissingDuplicateSourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        Integer lockedQueryCount = 0;
        Integer insertCount = 0;

        protected override List<Security_Source_Org__c> queryAndLockLocalSourceOrg(
            String orgId
        ) {
            lockedQueryCount++;
            return new List<Security_Source_Org__c>();
        }

        protected override SecuritySourceOrgService.SourceOrgInsertOutcome insertLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            insertCount++;
            SecuritySourceOrgService.SourceOrgInsertOutcome outcome = new SecuritySourceOrgService.SourceOrgInsertOutcome();
            outcome.duplicateValue = true;
            return outcome;
        }
    }

    private class RejectedInsertSourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        Integer lockedQueryCount = 0;
        Integer insertCount = 0;

        protected override List<Security_Source_Org__c> queryAndLockLocalSourceOrg(
            String orgId
        ) {
            lockedQueryCount++;
            return new List<Security_Source_Org__c>();
        }

        protected override SecuritySourceOrgService.SourceOrgInsertOutcome insertLocalSourceOrg(
            Security_Source_Org__c sourceOrg
        ) {
            insertCount++;
            return new SecuritySourceOrgService.SourceOrgInsertOutcome();
        }
    }

    private class ThrowingLockedQuerySourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        Integer lockedQueryCount = 0;

        protected override List<Security_Source_Org__c> queryAndLockLocalSourceOrg(
            String orgId
        ) {
            lockedQueryCount++;
            throw new SourceOrgGatewayTestException(
                'raw locked query detail with internal identifier'
            );
        }
    }

    private class SourceOrgGatewayTestException extends Exception {
    }

    private static Security_Scan__c buildScan(String correlationId) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Queued';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now();
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        return scan;
    }

    private static Security_Asset__c buildAsset(
        String assetName,
        String assetKey
    ) {
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = assetName;
        asset.AssetKey__c = assetKey;
        asset.AssetType__c = 'Connected App';
        asset.AssetStatus__c = 'Active';
        asset.RiskLevel__c = 'Unknown';
        asset.ExternalSystem__c = 'Salesforce';
        asset.AuthenticationType__c = 'OAuth 2.0';
        asset.PubliclyExposed__c = false;
        asset.FirstSeenAt__c = System.now();
        asset.LastSeenAt__c = System.now();
        asset.LastChangedAt__c = System.now();
        asset.CurrentSnapshotHash__c = 'source-context-hash';
        return asset;
    }

    private static Security_Metric__c buildMetric(Id scanId) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = 'Connected Apps';
        metric.MetricKey__c = 'source_org.test_metric';
        metric.MetricLabel__c = 'Source Org Test Metric';
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = 1;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'Safe test metric evidence.';
        metric.Recommendation__c = 'Review manually.';
        return metric;
    }

    private static Security_Finding__c buildFinding(Id scanId, Id assetId) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = scanId;
        finding.SecurityAsset__c = assetId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = 'source_org.finding';
        finding.FindingFingerprint__c = 'source-org-finding-fingerprint';
        finding.Title__c = 'Source org finding';
        finding.Category__c = 'Other';
        finding.Severity__c = 'Info';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 1;
        finding.Evidence__c = 'Safe finding evidence.';
        finding.Recommendation__c = 'Review manually.';
        finding.SourceObjectApiName__c = 'Security_Source_Org__c';
        finding.SourceRecordName__c = 'Source org finding';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Scan_Detail__c buildDetail(Id scanId) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c = 'source-org-detail';
        detail.Section__c = 'Connected Apps';
        detail.MetricKey__c = 'source_org.test_metric';
        detail.DetailType__c = 'Source Org Detail';
        detail.SourceObjectApiName__c = 'Security_Source_Org__c';
        detail.SourceRecordName__c = 'Source org detail';
        detail.Status__c = 'Info';
        detail.LastObservedAt__c = System.now();
        detail.RiskLevel__c = 'Info';
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = 'Safe detail evidence.';
        detail.Recommendation__c = 'Review manually.';
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Asset_Snapshot__c buildSnapshot(
        Id scanId,
        Id assetId
    ) {
        Security_Asset_Snapshot__c snapshot = new Security_Asset_Snapshot__c();
        snapshot.SecurityScan__c = scanId;
        snapshot.SecurityAsset__c = assetId;
        snapshot.ScanDate__c = Date.today();
        snapshot.AssetKey__c = 'SourceContext:001';
        snapshot.AssetName__c = 'Source Context Asset';
        snapshot.AssetType__c = 'Connected App';
        snapshot.AssetStatus__c = 'Active';
        snapshot.SourceObjectApiName__c = 'ConnectedApplication';
        snapshot.SourceRecordId__c = '0SO_SOURCE_CONTEXT';
        snapshot.ExternalSystem__c = 'Salesforce';
        snapshot.AuthenticationType__c = 'OAuth 2.0';
        snapshot.PubliclyExposed__c = false;
        snapshot.RiskLevel__c = 'Unknown';
        snapshot.SnapshotHash__c = 'source-context-hash';
        snapshot.DeltaStatus__c = 'New';
        snapshot.Evidence__c = 'Safe snapshot evidence.';
        return snapshot;
    }

    private static Security_Asset_Usage__c buildUsage(Id scanId, Id assetId) {
        Security_Asset_Usage__c usage = new Security_Asset_Usage__c();
        usage.SecurityScan__c = scanId;
        usage.SecurityAsset__c = assetId;
        usage.ScanDate__c = Date.today();
        usage.User__c = UserInfo.getUserId();
        usage.Username__c = UserInfo.getUserName();
        usage.UserActive__c = true;
        usage.UserFrozen__c = false;
        usage.UsageType__c = 'OAuth Token';
        usage.UsageStatus__c = 'Active';
        usage.LicenceSource__c = 'None';
        usage.LicenceName__c = 'Source Context Asset';
        usage.SourceObjectApiName__c = 'OAuthToken';
        usage.LastUsedAt__c = System.now();
        usage.UseCount__c = 1;
        usage.ExpectedForRole__c = false;
        usage.AccessMismatch__c = false;
        usage.RiskLevel__c = 'Info';
        usage.Evidence__c = 'Safe usage evidence.';
        return usage;
    }

    private static Security_Asset_Source__c buildAssetSource(Id assetId) {
        Security_Asset_Source__c source = new Security_Asset_Source__c();
        source.SecurityAsset__c = assetId;
        source.AssetSourceKey__c =
            UserInfo.getOrganizationId() + '|SourceContext|001';
        source.SourceOrgId__c = UserInfo.getOrganizationId();
        source.SourceOrgName__c = 'Test Org';
        source.SourceOrgType__c = 'Sandbox';
        source.SourceType__c = 'Connected App';
        source.SourceObjectApiName__c = 'ConnectedApplication';
        source.SourceRecordId__c = '0SO_SOURCE_CONTEXT';
        source.SourceRecordName__c = 'Source Context Asset';
        source.SourceStatus__c = 'Active';
        source.FirstSeenAt__c = System.now();
        source.LastSeenAt__c = System.now();
        source.LastChangedAt__c = System.now();
        source.SnapshotHash__c = 'source-context-hash';
        source.Evidence__c = 'Safe source evidence.';
        source.RetainUntil__c = Date.today().addDays(365);
        return source;
    }
}
