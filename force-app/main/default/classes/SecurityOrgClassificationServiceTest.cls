@IsTest
private class SecurityOrgClassificationServiceTest {
    @IsTest
    static void sandboxWinsOverProductionLookingOrganizationType() {
        assertClassification(
            true,
            'Enterprise Edition',
            SecurityOrgClassificationService.OrgClassification.Sandbox
        );
    }

    @IsTest
    static void developerEditionIsClassifiedAsNonProduction() {
        assertClassification(
            false,
            '  Developer Edition  ',
            SecurityOrgClassificationService.OrgClassification.DeveloperEdition
        );
    }

    @IsTest
    static void enterpriseEditionIsClassifiedAsProduction() {
        assertClassification(
            false,
            '  Enterprise Edition  ',
            SecurityOrgClassificationService.OrgClassification.Production
        );
    }

    @IsTest
    static void blankOrganizationTypeIsUnknown() {
        assertClassification(
            false,
            '   ',
            SecurityOrgClassificationService.OrgClassification.Unknown
        );
    }

    @IsTest
    static void nullOrganizationTypeIsUnknown() {
        assertClassification(
            false,
            null,
            SecurityOrgClassificationService.OrgClassification.Unknown
        );
    }

    @IsTest
    static void nonSandboxEditionDoesNotRequireEditionTaxonomy() {
        assertClassification(
            false,
            'Unlimited Edition',
            SecurityOrgClassificationService.OrgClassification.Production
        );
    }

    @IsTest
    static void operationalSourceOrgClassificationUsesOneBooleanMapping() {
        System.assertEquals(
            'Sandbox',
            SecurityOrgClassificationService.resolveOperationalSourceOrgType(
                true
            )
        );
        System.assertEquals(
            'Production',
            SecurityOrgClassificationService.resolveOperationalSourceOrgType(
                false
            )
        );
        System.assertEquals(
            'Unknown',
            SecurityOrgClassificationService.resolveOperationalSourceOrgType(
                null
            )
        );
    }

    @IsTest
    static void nullSandboxFlagIsUnknown() {
        assertClassification(
            null,
            'Enterprise Edition',
            SecurityOrgClassificationService.OrgClassification.Unknown
        );
    }

    @IsTest
    static void providerFailureIsUnknown() {
        SecurityOrgClassificationService.OrganizationProvider originalProvider = SecurityOrgClassificationService.provider;

        try {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = new ThrowingOrganizationProvider();

            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.Unknown,
                SecurityOrgClassificationService.getCurrentClassification()
            );
        } finally {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = originalProvider;
        }
    }

    @IsTest
    static void repeatedCallsReuseTransactionCache() {
        StubOrganizationProvider stubProvider = new StubOrganizationProvider(
            false,
            'Developer Edition'
        );
        SecurityOrgClassificationService.OrganizationProvider originalProvider = SecurityOrgClassificationService.provider;

        try {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = stubProvider;

            SecurityOrgClassificationService.OrgClassification firstResult = SecurityOrgClassificationService.getCurrentClassification();
            SecurityOrgClassificationService.OrgClassification secondResult = SecurityOrgClassificationService.getCurrentClassification();

            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.DeveloperEdition,
                firstResult
            );
            System.assertEquals(firstResult, secondResult);
            System.assertEquals(1, stubProvider.loadCount);
        } finally {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = originalProvider;
        }
    }

    @IsTest
    static void defaultProviderUsesRetainedContextWithoutOrganizationQuery() {
        Security_Source_Org__c retainedSourceOrg = new Security_Source_Org__c(
            Name = 'Retained classification context',
            Org_Id__c = UserInfo.getOrganizationId(),
            Org_Alias__c = 'Retained classification context',
            Org_Type__c = 'Production',
            Raw_Organization_Type__c = 'Developer Edition',
            Is_Local__c = true,
            Is_Active__c = true,
            Last_Seen_At__c = System.now()
        );

        SecurityOrgClassificationService.OrganizationProvider originalProvider = SecurityOrgClassificationService.provider;
        SecuritySourceOrgService.OrganizationContextProvider originalContextProvider = SecuritySourceOrgService.organizationContextProvider;
        SecuritySourceOrgService.SourceOrgDataGateway originalSourceOrgDataGateway = SecuritySourceOrgService.sourceOrgDataGateway;
        CountingSourceContextProvider countingContextProvider = new CountingSourceContextProvider();
        RetainedSourceOrgDataGateway retainedSourceOrgDataGateway = new RetainedSourceOrgDataGateway(
            retainedSourceOrg
        );

        try {
            SecuritySourceOrgService.cachedLocalSourceOrg = null;
            SecuritySourceOrgService.cachedOrganizationContext = null;
            SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
            SecuritySourceOrgService.organizationContextProvider = countingContextProvider;
            SecuritySourceOrgService.sourceOrgDataGateway = retainedSourceOrgDataGateway;
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = new DefaultOrganizationProvider();

            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.DeveloperEdition,
                SecurityOrgClassificationService.getCurrentClassification()
            );
            System.assertEquals(
                1,
                retainedSourceOrgDataGateway.queryCount,
                'Classification must load retained context exactly once.'
            );
            System.assertEquals(
                UserInfo.getOrganizationId(),
                retainedSourceOrgDataGateway.requestedOrgId,
                'Classification must request retained context for the current org.'
            );
            System.assertEquals(
                0,
                countingContextProvider.loadCount,
                'Retained context must prevent Organization from being queried on ordinary classification.'
            );
        } finally {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = originalProvider;
            SecuritySourceOrgService.organizationContextProvider = originalContextProvider;
            SecuritySourceOrgService.sourceOrgDataGateway = originalSourceOrgDataGateway;
            SecuritySourceOrgService.cachedLocalSourceOrg = null;
            SecuritySourceOrgService.cachedOrganizationContext = null;
            SecuritySourceOrgService.cachedOrganizationContextOrgId = null;
        }
    }

    @IsTest
    static void providerReplacementAndCacheResetIsolateState() {
        StubOrganizationProvider firstProvider = new StubOrganizationProvider(
            true,
            'Enterprise Edition'
        );
        StubOrganizationProvider secondProvider = new StubOrganizationProvider(
            false,
            'Developer Edition'
        );
        NullSnapshotOrganizationProvider nullSnapshotProvider = new NullSnapshotOrganizationProvider();
        SecurityOrgClassificationService.OrganizationProvider originalProvider = SecurityOrgClassificationService.provider;

        try {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = firstProvider;

            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.Sandbox,
                SecurityOrgClassificationService.getCurrentClassification()
            );

            SecurityOrgClassificationService.provider = secondProvider;
            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.DeveloperEdition,
                SecurityOrgClassificationService.getCurrentClassification()
            );
            System.assertEquals(1, firstProvider.loadCount);
            System.assertEquals(1, secondProvider.loadCount);

            secondProvider.organizationType = 'Enterprise Edition';
            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.DeveloperEdition,
                SecurityOrgClassificationService.getCurrentClassification()
            );

            SecurityOrgClassificationService.resetClassificationCache();
            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.Production,
                SecurityOrgClassificationService.getCurrentClassification()
            );
            System.assertEquals(2, secondProvider.loadCount);

            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = nullSnapshotProvider;
            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.Unknown,
                SecurityOrgClassificationService.getCurrentClassification()
            );
            System.assertEquals(1, nullSnapshotProvider.loadCount);

            SecurityOrgClassificationService.resetClassificationCache();
            // Match the fallback provider's next key so no org query runs.
            SecurityOrgClassificationService.cachedProviderCacheKey =
                SecurityOrgClassificationService.nextProviderCacheKey + 1;
            SecurityOrgClassificationService.cachedClassification = SecurityOrgClassificationService.OrgClassification.Production;
            SecurityOrgClassificationService.provider = null;
            Integer queryCountBeforeProviderFallback = Limits.getQueries();
            System.assertEquals(
                SecurityOrgClassificationService.OrgClassification.Production,
                SecurityOrgClassificationService.getCurrentClassification()
            );
            System.assertEquals(
                queryCountBeforeProviderFallback,
                Limits.getQueries()
            );
            System.assertNotEquals(
                null,
                SecurityOrgClassificationService.provider
            );
        } finally {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = originalProvider;
        }
    }

    private static void assertClassification(
        Boolean isSandbox,
        String organizationType,
        SecurityOrgClassificationService.OrgClassification expectedClassification
    ) {
        StubOrganizationProvider stubProvider = new StubOrganizationProvider(
            isSandbox,
            organizationType
        );
        SecurityOrgClassificationService.OrganizationProvider originalProvider = SecurityOrgClassificationService.provider;

        try {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = stubProvider;

            System.assertEquals(
                expectedClassification,
                SecurityOrgClassificationService.getCurrentClassification()
            );
            System.assertEquals(1, stubProvider.loadCount);
        } finally {
            SecurityOrgClassificationService.resetClassificationCache();
            SecurityOrgClassificationService.provider = originalProvider;
        }
    }

    private class StubOrganizationProvider extends SecurityOrgClassificationService.OrganizationProvider {
        private Boolean isSandbox;
        private String organizationType;
        private Integer loadCount = 0;

        StubOrganizationProvider(Boolean isSandbox, String organizationType) {
            this.isSandbox = isSandbox;
            this.organizationType = organizationType;
        }

        protected override SecurityOrgClassificationService.OrganizationSnapshot loadCurrentOrganization() {
            loadCount++;
            return new SecurityOrgClassificationService.OrganizationSnapshot(
                isSandbox,
                organizationType
            );
        }
    }

    private class ThrowingOrganizationProvider extends SecurityOrgClassificationService.OrganizationProvider {
        protected override SecurityOrgClassificationService.OrganizationSnapshot loadCurrentOrganization() {
            throw new OrgClassificationTestException(
                'Simulated organization query failure.'
            );
        }
    }

    private class NullSnapshotOrganizationProvider extends SecurityOrgClassificationService.OrganizationProvider {
        private Integer loadCount = 0;

        protected override SecurityOrgClassificationService.OrganizationSnapshot loadCurrentOrganization() {
            loadCount++;
            return null;
        }
    }

    private class RetainedSourceOrgDataGateway extends SecuritySourceOrgService.SourceOrgDataGateway {
        private Security_Source_Org__c retainedSourceOrg;
        Integer queryCount = 0;
        String requestedOrgId;

        RetainedSourceOrgDataGateway(Security_Source_Org__c retainedSourceOrg) {
            this.retainedSourceOrg = retainedSourceOrg;
        }

        protected override List<Security_Source_Org__c> queryLocalSourceOrg(
            String orgId
        ) {
            queryCount++;
            requestedOrgId = orgId;
            return new List<Security_Source_Org__c>{ retainedSourceOrg };
        }
    }

    private class CountingSourceContextProvider extends SecuritySourceOrgService.OrganizationContextProvider {
        Integer loadCount = 0;

        protected override SecuritySourceOrgService.OrganizationContext loadCurrentOrganization() {
            loadCount++;
            return new SecuritySourceOrgService.OrganizationContext(
                false,
                'Must Not Be Queried'
            );
        }
    }

    private class DefaultOrganizationProvider extends SecurityOrgClassificationService.OrganizationProvider {
    }

    private class OrgClassificationTestException extends Exception {
    }
}
