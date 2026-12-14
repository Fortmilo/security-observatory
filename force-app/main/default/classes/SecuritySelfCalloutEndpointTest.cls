@IsTest
private class SecuritySelfCalloutEndpointTest {
    private static final String MANAGED_SELF_CALLOUT_PREFIX = 'callout:fortmilo__Security_Observatory_Self';
    private static final String SOURCE_SELF_CALLOUT_PREFIX = 'callout:Security_Observatory_Self';

    @IsTest
    static void packagedNamespaceResolvesQualifiedSelfCallout() {
        System.assertEquals(
            MANAGED_SELF_CALLOUT_PREFIX,
            SecuritySelfCalloutEndpoint.buildCalloutPrefix('fortmilo'),
            'Installed managed runtime must use the namespace-qualified Named Credential; beta 1.0.0.13 proved the bare reference fails before HTTP.'
        );
    }

    @IsTest
    static void emptyNamespaceResolvesBareSelfCallout() {
        for (String namespacePrefix : new List<String>{ '', null, '  ' }) {
            System.assertEquals(
                SOURCE_SELF_CALLOUT_PREFIX,
                SecuritySelfCalloutEndpoint.buildCalloutPrefix(namespacePrefix),
                'Source execution without a namespace must keep the bare Named Credential reference.'
            );
        }
    }

    @IsTest
    static void unrecognisedNamespaceFailsClosed() {
        Integer failClosedCount = 0;
        List<String> unrecognisedNamespaces = new List<String>{
            'acme',
            'fortmilo_',
            'fortmilo.',
            'Security_Observatory'
        };
        for (String namespacePrefix : unrecognisedNamespaces) {
            try {
                SecuritySelfCalloutEndpoint.buildCalloutPrefix(namespacePrefix);
                System.assert(
                    false,
                    'An unrecognised namespace must not produce a callout reference.'
                );
            } catch (SecuritySelfCalloutEndpoint.SelfCalloutEndpointException expectedException) {
                System.assertEquals(
                    false,
                    expectedException.getMessage().contains(namespacePrefix),
                    'The failure message must not echo the resolved namespace.'
                );
                failClosedCount++;
            }
        }
        System.assertEquals(unrecognisedNamespaces.size(), failClosedCount);
    }

    @IsTest
    static void productionResolutionFollowsPackageCodeNamespace() {
        SecuritySelfCalloutEndpoint.namespacePrefixOverride = null;

        String runtimeNamespace = SecuritySelfCalloutEndpoint.runtimeNamespacePrefix();
        Set<String> resolverClassNamespaces = new Set<String>();
        for (ApexClass resolverClass : [
            SELECT NamespacePrefix
            FROM ApexClass
            WHERE Name = 'SecuritySelfCalloutEndpoint'
        ]) {
            resolverClassNamespaces.add(
                resolverClass.NamespacePrefix == null
                    ? ''
                    : resolverClass.NamespacePrefix
            );
        }

        System.assert(
            resolverClassNamespaces.contains(runtimeNamespace),
            'Production resolution must use the namespace that owns the resolver class, not the org namespace.'
        );
        System.assertEquals(
            SecuritySelfCalloutEndpoint.buildCalloutPrefix(runtimeNamespace),
            SecuritySelfCalloutEndpoint.calloutPrefix(),
            'The production prefix must come from the runtime namespace without a test override.'
        );
        System.assert(
            new Set<String>{
                    MANAGED_SELF_CALLOUT_PREFIX,
                    SOURCE_SELF_CALLOUT_PREFIX
                }
                .contains(SecuritySelfCalloutEndpoint.calloutPrefix()),
            'The production prefix must be one of the two supported Named Credential references.'
        );
    }

    @IsTest
    static void namespaceOverrideReplacesOnlyTheNamespaceInput() {
        SecuritySelfCalloutEndpoint.namespacePrefixOverride = 'fortmilo';
        System.assertEquals(
            MANAGED_SELF_CALLOUT_PREFIX,
            SecuritySelfCalloutEndpoint.calloutPrefix()
        );

        SecuritySelfCalloutEndpoint.namespacePrefixOverride = '';
        System.assertEquals(
            SOURCE_SELF_CALLOUT_PREFIX,
            SecuritySelfCalloutEndpoint.calloutPrefix()
        );
    }
}
