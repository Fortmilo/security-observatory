// Single authority for the Security Observatory self-callout Named Credential
// reference. Every packaged Tooling API request must build its endpoint from
// calloutPrefix(); scripts/check-managed-auth-package-boundary.mjs rejects any
// other packaged production class that constructs a callout reference.
//
// Beta 1.0.0.13 managed subscriber runtime proved that the bare reference fails
// with System.CalloutException before HTTP, while the namespace-qualified
// reference returns the Tooling response. Source execution without a namespace
// still resolves only the bare reference.
public inherited sharing class SecuritySelfCalloutEndpoint {
    private static final String CALLOUT_SCHEME = 'callout:';
    private static final String NAMED_CREDENTIAL_DEVELOPER_NAME = 'Security_Observatory_Self';
    private static final String PACKAGE_NAMESPACE = 'fortmilo';
    private static final String NAMESPACE_SEPARATOR = '__';

    @TestVisible
    private static String namespacePrefixOverride;

    public static String calloutPrefix() {
        return buildCalloutPrefix(runtimeNamespacePrefix());
    }

    @TestVisible
    private static String buildCalloutPrefix(String namespacePrefix) {
        if (String.isBlank(namespacePrefix)) {
            return CALLOUT_SCHEME + NAMED_CREDENTIAL_DEVELOPER_NAME;
        }
        if (namespacePrefix == PACKAGE_NAMESPACE) {
            return CALLOUT_SCHEME +
                PACKAGE_NAMESPACE +
                NAMESPACE_SEPARATOR +
                NAMED_CREDENTIAL_DEVELOPER_NAME;
        }
        throw new SelfCalloutEndpointException(
            'Security Observatory self-callout namespace is not recognised.'
        );
    }

    // The packaged Named Credential ships in the same package as this class, so
    // this class's own namespace is the Named Credential's namespace. The org
    // namespace must not be used: it is blank in a no-namespace subscriber org,
    // which would reproduce the beta 1.0.0.13 failure.
    @TestVisible
    private static String runtimeNamespacePrefix() {
        if (Test.isRunningTest() && namespacePrefixOverride != null) {
            return namespacePrefixOverride;
        }
        String typeName = SecuritySelfCalloutEndpoint.class.getName();
        return typeName.contains('.') ? typeName.substringBefore('.') : '';
    }

    public class SelfCalloutEndpointException extends Exception {
    }
}
