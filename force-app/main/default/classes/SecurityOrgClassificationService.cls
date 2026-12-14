public inherited sharing class SecurityOrgClassificationService {
    public enum OrgClassification {
        Production,
        Sandbox,
        DeveloperEdition,
        Unknown
    }

    @TestVisible
    private static Integer nextProviderCacheKey = 0;
    @TestVisible
    private static Integer cachedProviderCacheKey;
    @TestVisible
    private static OrgClassification cachedClassification;
    @TestVisible
    private static OrganizationProvider provider = new OrganizationProvider();

    @TestVisible
    private class OrganizationSnapshot {
        public Boolean isSandbox;
        public String organizationType;

        public OrganizationSnapshot(
            Boolean isSandbox,
            String organizationType
        ) {
            this.isSandbox = isSandbox;
            this.organizationType = organizationType;
        }
    }

    @TestVisible
    private virtual class OrganizationProvider {
        private Integer cacheKey;

        protected OrganizationProvider() {
            nextProviderCacheKey++;
            cacheKey = nextProviderCacheKey;
        }

        protected virtual Integer getCacheKey() {
            return cacheKey;
        }

        protected virtual OrganizationSnapshot loadCurrentOrganization() {
            SecuritySourceOrgService.OrganizationContext sourceContext = SecuritySourceOrgService.getCurrentOrganizationContext();
            return new OrganizationSnapshot(
                sourceContext == null ? null : sourceContext.isSandbox,
                sourceContext == null ? null : sourceContext.rawOrganizationType
            );
        }
    }

    public static OrgClassification getCurrentClassification() {
        OrganizationProvider effectiveProvider = getEffectiveProvider();
        Integer providerCacheKey = effectiveProvider.getCacheKey();

        if (
            cachedClassification != null &&
            cachedProviderCacheKey == providerCacheKey
        ) {
            return cachedClassification;
        }

        OrgClassification classification = OrgClassification.Unknown;
        try {
            classification = classify(
                effectiveProvider.loadCurrentOrganization()
            );
        } catch (Exception ignoredException) {
            classification = OrgClassification.Unknown;
        }

        cachedProviderCacheKey = providerCacheKey;
        cachedClassification = classification;
        return cachedClassification;
    }

    private static OrganizationProvider getEffectiveProvider() {
        if (provider == null) {
            provider = new OrganizationProvider();
        }

        return provider;
    }

    private static OrgClassification classify(
        OrganizationSnapshot organizationSnapshot
    ) {
        if (organizationSnapshot == null) {
            return OrgClassification.Unknown;
        }

        if (organizationSnapshot.isSandbox == true) {
            return OrgClassification.Sandbox;
        }

        if (organizationSnapshot.isSandbox != false) {
            return OrgClassification.Unknown;
        }

        String organizationType = organizationSnapshot.organizationType;
        if (String.isBlank(organizationType)) {
            return OrgClassification.Unknown;
        }

        String trimmedOrganizationType = organizationType.trim();
        if (trimmedOrganizationType == 'Developer Edition') {
            return OrgClassification.DeveloperEdition;
        }

        return OrgClassification.Production;
    }

    public static String resolveOperationalSourceOrgType(Boolean isSandbox) {
        if (isSandbox == true) {
            return 'Sandbox';
        }
        if (isSandbox == false) {
            return 'Production';
        }
        return 'Unknown';
    }

    @TestVisible
    private static void resetClassificationCache() {
        cachedProviderCacheKey = null;
        cachedClassification = null;
    }
}
