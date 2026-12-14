public inherited sharing class SecurityToolingPreflightService {
    public static final String CLASSIFICATION_AVAILABLE = 'Available';
    public static final String CLASSIFICATION_NAMED_CREDENTIAL_MISSING = 'NamedCredentialMissing';
    public static final String CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED = 'PrincipalUnauthenticated';
    public static final String CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS = 'ForbiddenOrInsufficientAccess';
    public static final String CLASSIFICATION_CALLOUT_DISABLED = 'CalloutDisabled';
    public static final String CLASSIFICATION_UNAVAILABLE = 'Unavailable';
    public static final String CLASSIFICATION_UNKNOWN = 'Unknown';

    public static final String SETUP_STATE_INSTALLED = 'INSTALLED';
    public static final String SETUP_STATE_SETUP_REQUIRED = 'SETUP_REQUIRED';
    public static final String SETUP_STATE_CALLOUT_ENABLE_REQUIRED = 'CALLOUT_ENABLE_REQUIRED';
    public static final String SETUP_STATE_AUTHENTICATION_REQUIRED = 'AUTHENTICATION_REQUIRED';
    public static final String SETUP_STATE_TOOLING_SMOKE_REQUIRED = 'TOOLING_SMOKE_REQUIRED';
    public static final String SETUP_STATE_READY = 'READY';
    public static final String SETUP_STATE_CONNECTION_ATTENTION = 'CONNECTION_ATTENTION';

    private static final String NAMED_CREDENTIAL_DEVELOPER_NAME = 'Security_Observatory_Self';
    private static final String NAMED_PRINCIPAL_NAME = 'Security_Observatory_Self_Principal';
    private static final String PACKAGED_EAIP_FULL_NAME = 'fortmilo__Security_Observatory_Self_EAIP';
    private static final String PACKAGED_NAMED_CREDENTIAL_FULL_NAME = 'fortmilo__Security_Observatory_Self';
    private static final String PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME = 'fortmilo__Security_Observatory_Self_EC';
    private static final String MANAGED_NAMESPACE_PREFIX = 'fortmilo__';
    private static final String MANAGED_BY_NAMESPACE_PARAMETER = 'ManagedByNamespace';
    private static final String SUBSCRIBER_MODE_PARAMETER_VALUE = '["SubscriberMode"]';
    private static final String ENDPOINT_PREPARATION_SUCCESS_MESSAGE = 'Endpoints prepared.';
    private static final String ENDPOINT_PREPARATION_FAILURE_MESSAGE = 'Endpoints could not be prepared. Confirm Security Observatory Admin access and review Salesforce Setup, then try again.';
    private static final String ENDPOINT_PREPARATION_EAIP_GET_FAILED = 'EAIP_GET_FAILED';
    private static final String ENDPOINT_PREPARATION_NAMED_CREDENTIAL_GET_FAILED = 'NAMED_CREDENTIAL_GET_FAILED';
    private static final String ENDPOINT_PREPARATION_EAIP_UPDATE_FAILED = 'EAIP_UPDATE_FAILED';
    private static final String ENDPOINT_PREPARATION_NAMED_CREDENTIAL_UPDATE_FAILED = 'NAMED_CREDENTIAL_UPDATE_FAILED';
    private static final String ENDPOINT_PREPARATION_READY_ALREADY_REACHED = 'READY_ALREADY_REACHED';
    private static final String ENDPOINT_PREPARATION_AUTHENTICATED_PROTECTED = 'AUTHENTICATED_CONNECTION_PROTECTED';
    private static final String ENDPOINT_PREPARATION_AUTHENTICATION_UNKNOWN = 'AUTHENTICATION_STATUS_UNAVAILABLE';
    private static final String ENDPOINT_PREPARATION_AUTHENTICATED_MESSAGE = 'Automatic endpoint preparation is protected because this connection is already authenticated. Review the packaged endpoints in Salesforce Setup, then Recheck status.';
    private static final String ENDPOINT_PREPARATION_AUTHENTICATION_UNKNOWN_MESSAGE = 'Salesforce could not confirm Named Principal authentication. Review the packaged endpoints in Salesforce Setup, then Recheck status.';
    private static final String LEGACY_READY_METRIC_KEY = 'tooling_api.self_callout.status';
    private static final String LEGACY_READY_STATUS = 'Available';
    private static final String CHECKLIST_AUTHENTICATED_STATUS = 'Authenticated';
    private static final String CHECKLIST_NOT_INSPECTED_STATUS = 'Not inspected';
    private static final String CHECKLIST_NOT_CHECKED_STATUS = 'Not currently checked';
    private static final String CHECKLIST_PREVIOUSLY_VERIFIED_STATUS = 'Previously verified';
    private static final String CHECKLIST_UNKNOWN_STATUS = 'Unknown';
    private static final String TOOLING_QUERY_PATH = '/services/data/v66.0/tooling/query/?q=';
    private static final String PREFLIGHT_QUERY = 'SELECT Id FROM SecurityHealthCheck LIMIT 1';
    @TestVisible
    private static final String READINESS_STATE_SAVE_FAILED_MESSAGE = 'Tooling connection succeeded, but Security Observatory could not save its readiness state. Check Security Observatory Admin access and try again.';
    @TestVisible
    private static final String WRONG_ORG_ENDPOINT_MESSAGE = 'The Security Observatory self-callout endpoint does not match the current Salesforce org. Review the Named Credential in Salesforce Setup, then verify the Tooling connection again.';
    @TestVisible
    private static final String CALLOUT_ENABLE_REQUIRED_MESSAGE = 'Open the Named Credential Security_Observatory_Self in Salesforce Setup. Click Edit, tick Enabled for Callouts, then click Save. Return to Security Observatory and click Recheck status before continuing.';
    @TestVisible
    private static final String AUTHENTICATION_REQUIRED_MESSAGE = 'In Salesforce Setup, open the External Credential Security_Observatory_Self_EC. Find the Named Principal Security_Observatory_Self_Principal and authenticate it. Complete the Salesforce login and approval flow. Return to Security Observatory and click Recheck status.';
    @TestVisible
    private static final String PERMISSION_ATTENTION_MESSAGE = 'Salesforce rejected the Tooling connection because the authenticated principal lacks required access. Review the principal\'s Salesforce permissions before trying again.';
    @TestVisible
    private static final String CONNECTION_UNAVAILABLE_MESSAGE = 'The Tooling connection is temporarily unavailable. Retry Verify when the connection is available.';
    @TestVisible
    private static final String CONNECTION_CHECK_FAILED_MESSAGE = 'Connection check failed. Review the Named Credential authentication and callout settings before trying again.';
    @TestVisible
    private static final String UNEXPECTED_RESPONSE_MESSAGE = 'Connection check failed because Salesforce returned an unexpected Tooling response. Review the Named Credential authentication and callout settings before trying again.';

    private static final String ERROR_CATEGORY_READY = 'Ready';
    private static final String ERROR_CATEGORY_SETUP_MISSING = 'SetupMissing';
    private static final String ERROR_CATEGORY_AUTHORISATION_MISSING = 'AuthorisationMissing';
    private static final String ERROR_CATEGORY_INSUFFICIENT_ACCESS = 'InsufficientAccess';
    private static final String ERROR_CATEGORY_CALLOUT_FAILURE = 'CalloutFailure';
    private static final String ERROR_CATEGORY_CONNECTION_UNAVAILABLE = 'ConnectionUnavailable';
    private static final String ERROR_CATEGORY_UNEXPECTED_RESPONSE = 'UnexpectedResponse';
    private static final String ERROR_CATEGORY_UNKNOWN = 'Unknown';

    @TestVisible
    private static PreflightResult testPreflightResult;
    @TestVisible
    private static Integer checkSelfCalloutAccessInvocationCount = 0;
    @TestVisible
    private static SetupMetadataGateway setupMetadataGateway = new SetupMetadataGateway();
    @TestVisible
    private static Integer setupMetadataGatewayInvocationCount = 0;
    @TestVisible
    private static EndpointPreparationGateway endpointPreparationGateway = new EndpointPreparationGateway();
    @TestVisible
    private static String lastNamedCredentialInspectionTarget;
    @TestVisible
    private static String lastExternalCredentialInspectionTarget;
    @TestVisible
    private static Boolean hasEverReachedReadyOverride = false;
    @TestVisible
    private static Boolean connectionAttentionOverride = false;
    @TestVisible
    private static Boolean persistReadyMarkerOverride;
    @TestVisible
    private static Boolean simulateEndpointPreparationFailure = false;
    @TestVisible
    private static Integer endpointPreparationInvocationCount = 0;

    public class SetupReadinessResult {
        @AuraEnabled
        public String state;
        @AuraEnabled
        public String message;
        @AuraEnabled
        public Boolean hasEverReachedReady;
        @AuraEnabled
        public Boolean runScanAvailable;
        @AuraEnabled
        public Boolean canPerformSetupActions;
        @AuraEnabled
        public String packageComponentsStatus;
        @AuraEnabled
        public String endpointStatus;
        @AuraEnabled
        public Boolean endpointPreparationAvailable;
        @AuraEnabled
        public String calloutEnableStatus;
        @AuraEnabled
        public String principalAccessStatus;
        @AuraEnabled
        public String oauthAuthenticationStatus;
        @AuraEnabled
        public String eaipCallbackUrl;
        @AuraEnabled
        public String eaipSetupUrl;
        @AuraEnabled
        public String namedCredentialSetupUrl;
        @AuraEnabled
        public String eaipStatusMessage;
        @AuraEnabled
        public String calloutStatusMessage;
        @AuraEnabled
        public String authenticationStatusMessage;
        @AuraEnabled
        public String toolingConnectionStatus;
        @AuraEnabled
        public String toolingClassification;
        @AuraEnabled
        public Boolean verificationAttempted;
        @AuraEnabled
        public Boolean verificationRetryAvailable;
    }

    @TestVisible
    private class SetupMetadataSnapshot {
        @TestVisible
        Boolean namedCredentialPresent;
        @TestVisible
        Boolean externalCredentialPresent;
        @TestVisible
        Boolean endpointMatchesCurrentOrg;
        @TestVisible
        Boolean namedCredentialEndpointMatchesCurrentOrg;
        @TestVisible
        Boolean eaipEndpointsMatchCurrentOrg;
        @TestVisible
        Boolean endpointUsesPackagedPlaceholder;
        @TestVisible
        Boolean calloutsEnabled;
        @TestVisible
        Boolean oauthConnectionVerified;
        @TestVisible
        String eaipCallbackUrl;
        @TestVisible
        String eaipSetupUrl;
        @TestVisible
        String namedCredentialSetupUrl;
        @TestVisible
        String eaipStatusMessage;
    }

    @TestVisible
    private virtual class SetupMetadataGateway {
        protected virtual SetupMetadataSnapshot inspectCurrentUserSetup() {
            SetupMetadataSnapshot snapshot = new SetupMetadataSnapshot();

            try {
                ConnectApi.NamedCredential namedCredential = getNamedCredentialForInspection();
                snapshot.namedCredentialPresent = namedCredential != null;
                if (namedCredential != null) {
                    snapshot.namedCredentialSetupUrl = buildNamedCredentialSetupUrl(
                        namedCredential.id
                    );
                    snapshot.calloutsEnabled = namedCredential.calloutStatus ==
                        ConnectApi.CalloutStatus.Enabled
                        ? true
                        : namedCredential.calloutStatus ==
                              ConnectApi.CalloutStatus.Disabled
                              ? false
                              : null;
                    snapshot.namedCredentialEndpointMatchesCurrentOrg = endpointsMatch(
                        namedCredential.calloutUrl,
                        URL.getOrgDomainUrl().toExternalForm()
                    );
                    snapshot.endpointUsesPackagedPlaceholder = endpointsMatch(
                        namedCredential.calloutUrl,
                        'https://' + 'security-observatory.invalid'
                    );
                } else {
                    snapshot.namedCredentialEndpointMatchesCurrentOrg = false;
                    snapshot.endpointUsesPackagedPlaceholder = false;
                }
            } catch (Exception ignoredNamedCredentialException) {
                snapshot.namedCredentialPresent = null;
                snapshot.namedCredentialEndpointMatchesCurrentOrg = null;
                snapshot.endpointUsesPackagedPlaceholder = null;
                snapshot.calloutsEnabled = null;
            }

            try {
                ConnectApi.ExternalCredential externalCredential = getExternalCredentialForInspection();
                snapshot.externalCredentialPresent = externalCredential != null;
                snapshot.oauthConnectionVerified = inspectNamedPrincipalAuthentication(
                    externalCredential
                );
            } catch (Exception ignoredExternalCredentialException) {
                snapshot.externalCredentialPresent = null;
                snapshot.oauthConnectionVerified = null;
            }

            try {
                // Read only structural fields. Never inspect or serialize credentials.
                ConnectApi.ExternalAuthIdentityProvider eaip = getEaipForInspection();
                snapshot.eaipCallbackUrl = safeEaipCallbackUrl(
                    eaip == null ? null : eaip.callbackUrl
                );
                if (eaip == null) {
                    snapshot.eaipEndpointsMatchCurrentOrg = false;
                    snapshot.eaipStatusMessage = 'External Auth Identity Provider Security_Observatory_Self_EAIP is missing. Review the package installation.';
                } else {
                    snapshot.eaipSetupUrl = buildEaipSetupUrl(eaip.id);
                    String baseUrl = normaliseEndpoint(
                        URL.getOrgDomainUrl().toExternalForm()
                    );
                    snapshot.eaipEndpointsMatchCurrentOrg = eaipEndpointsMatchCurrentOrg(
                        eaip,
                        baseUrl
                    );
                    if (snapshot.eaipCallbackUrl == null) {
                        snapshot.eaipStatusMessage = 'Salesforce did not return a supported callback URL. Open External Auth Identity Provider Security_Observatory_Self_EAIP and recheck status.';
                    }
                }
            } catch (Exception ignoredEaipException) {
                snapshot.eaipEndpointsMatchCurrentOrg = null;
                snapshot.eaipStatusMessage = 'Salesforce could not read External Auth Identity Provider Security_Observatory_Self_EAIP. Review Setup access and recheck status.';
            }
            if (
                snapshot.namedCredentialEndpointMatchesCurrentOrg == false ||
                snapshot.eaipEndpointsMatchCurrentOrg == false
            ) {
                snapshot.endpointMatchesCurrentOrg = false;
            } else if (
                snapshot.namedCredentialEndpointMatchesCurrentOrg == true &&
                snapshot.eaipEndpointsMatchCurrentOrg == true
            ) {
                snapshot.endpointMatchesCurrentOrg = true;
            }
            return snapshot;
        }

        protected virtual ConnectApi.ExternalAuthIdentityProvider getEaipForInspection() {
            if (Test.isRunningTest()) {
                throw new System.CalloutException(
                    'Setup metadata inspection unavailable.'
                );
            }
            return ConnectApi.NamedCredentials.getExternalAuthIdentityProvider(
                PACKAGED_EAIP_FULL_NAME
            );
        }

        // Managed subscriber ConnectApi lookups resolve only the qualified
        // package identities; bare developer names were runtime-proven to fail.
        protected virtual ConnectApi.NamedCredential getNamedCredentialForInspection() {
            if (Test.isRunningTest()) {
                lastNamedCredentialInspectionTarget = PACKAGED_NAMED_CREDENTIAL_FULL_NAME;
                throw new System.CalloutException(
                    'Setup metadata inspection unavailable.'
                );
            }
            return ConnectApi.NamedCredentials.getNamedCredential(
                PACKAGED_NAMED_CREDENTIAL_FULL_NAME
            );
        }

        protected virtual ConnectApi.ExternalCredential getExternalCredentialForInspection() {
            if (Test.isRunningTest()) {
                lastExternalCredentialInspectionTarget = PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME;
                throw new System.CalloutException(
                    'Setup metadata inspection unavailable.'
                );
            }
            return ConnectApi.NamedCredentials.getExternalCredential(
                PACKAGED_EXTERNAL_CREDENTIAL_FULL_NAME
            );
        }
    }

    @TestVisible
    private virtual class EndpointPreparationGateway {
        protected virtual ConnectApi.ExternalAuthIdentityProvider getEaip() {
            return ConnectApi.NamedCredentials.getExternalAuthIdentityProvider(
                PACKAGED_EAIP_FULL_NAME
            );
        }

        protected virtual ConnectApi.NamedCredential getNamedCredential() {
            return ConnectApi.NamedCredentials.getNamedCredential(
                PACKAGED_NAMED_CREDENTIAL_FULL_NAME
            );
        }

        protected virtual void updateEaip(
            ConnectApi.ExternalAuthIdentityProviderInput input
        ) {
            ConnectApi.NamedCredentials.updateExternalAuthIdentityProvider(
                PACKAGED_EAIP_FULL_NAME,
                input
            );
        }

        protected virtual void updateNamedCredential(
            ConnectApi.NamedCredentialInput input
        ) {
            ConnectApi.NamedCredentials.updateNamedCredential(
                PACKAGED_NAMED_CREDENTIAL_FULL_NAME,
                input
            );
        }
    }

    @TestVisible
    private static String safeEaipCallbackUrl(String callbackUrl) {
        if (String.isBlank(callbackUrl))
            return null;
        try {
            Url callback = new Url(callbackUrl);
            String host = callback.getHost().toLowerCase();
            if (
                callback.getProtocol() != 'https' ||
                !host.endsWith('.salesforce.com') ||
                callback.getPath() != '/services/extidp/callback' ||
                !String.isBlank(callback.getUserInfo()) ||
                !String.isBlank(callback.getQuery()) ||
                !String.isBlank(callback.getRef()) ||
                callback.getPort() != -1
            )
                return null;
            return callbackUrl;
        } catch (Exception ignoredCallbackException) {
            return null;
        }
    }

    @TestVisible
    private static String buildEaipSetupUrl(String eaipId) {
        String safeId = safeSetupRecordId(eaipId, '1IP');
        return safeId == null
            ? null
            : '/lightning/setup/NamedCredential/ExternalAuthIdentityProvider/' +
              safeId +
              '/view';
    }

    @TestVisible
    private static String buildNamedCredentialSetupUrl(
        String namedCredentialId
    ) {
        String safeId = safeSetupRecordId(namedCredentialId, '0XA');
        return safeId == null
            ? null
            : '/lightning/setup/NamedCredential/' + safeId + '/view';
    }

    private static String safeSetupRecordId(
        String recordId,
        String expectedPrefix
    ) {
        String safeId = String.isBlank(recordId) ? null : recordId.trim();
        if (
            String.isBlank(safeId) ||
            String.isBlank(expectedPrefix) ||
            !safeId.startsWith(expectedPrefix) ||
            !Pattern.compile('^[A-Za-z0-9]{15}([A-Za-z0-9]{3})?$')
                .matcher(safeId)
                .matches()
        ) {
            return null;
        }
        return safeId;
    }

    private static Boolean inspectNamedPrincipalAuthentication(
        ConnectApi.ExternalCredential source
    ) {
        if (source == null || source.principals == null) {
            return false;
        }
        for (
            ConnectApi.ExternalCredentialPrincipal principal : source.principals
        ) {
            if (
                principal == null ||
                resolvePackageDeveloperName(principal.principalName) !=
                NAMED_PRINCIPAL_NAME ||
                principal.principalType !=
                ConnectApi.CredentialPrincipalType.NamedPrincipal
            ) {
                continue;
            }
            // Configured is the documented status; aggregate Configured alone
            // only proves that some principal has credentials, never this one.
            if (
                principal.authenticationStatus ==
                ConnectApi.CredentialAuthenticationStatus.NotConfigured
            ) {
                return false;
            }
            if (
                principal.authenticationStatus ==
                ConnectApi.CredentialAuthenticationStatus.Configured &&
                source.authenticationStatus !=
                ConnectApi.CredentialAuthenticationStatus.NotConfigured
            ) {
                return true;
            }
            return null;
        }
        // The read succeeded, but the expected Named Principal is absent.
        return false;
    }

    private class ReadyEvidence {
        Boolean markerPresent = false;
        Boolean connectionAttentionPresent = false;
        Boolean legacyAvailableProofPresent = false;
    }

    public class PreflightResult {
        public Boolean available;
        public Boolean unavailable;
        public Boolean setupMissing;
        public Boolean unauthorised;
        public String classification;
        public String errorCategory;
        public String safeMessage;
        public Integer httpStatusCode;
        public String namedCredentialDeveloperName;
    }

    public class EndpointPreparationResult {
        @AuraEnabled
        public Boolean success { get; private set; }
        @AuraEnabled
        public String message { get; private set; }
        @AuraEnabled
        public String baseUrl { get; private set; }
        @AuraEnabled
        public String authorizeUrl { get; private set; }
        @AuraEnabled
        public String tokenUrl { get; private set; }
        @AuraEnabled
        public String failureCategory { get; private set; }
        @AuraEnabled
        public Boolean namedCredentialUpdated { get; private set; }

        private EndpointPreparationResult(
            Boolean success,
            String message,
            String baseUrl,
            String authorizeUrl,
            String tokenUrl,
            String failureCategory,
            Boolean namedCredentialUpdated
        ) {
            this.success = success;
            this.message = message;
            this.baseUrl = baseUrl;
            this.authorizeUrl = authorizeUrl;
            this.tokenUrl = tokenUrl;
            this.failureCategory = failureCategory;
            this.namedCredentialUpdated = namedCredentialUpdated == true;
        }
    }

    public static EndpointPreparationResult prepareSubscriberEndpoints() {
        if (Test.isRunningTest()) {
            endpointPreparationInvocationCount++;
        }

        String failureCategory = ENDPOINT_PREPARATION_EAIP_GET_FAILED;
        try {
            if (Test.isRunningTest() && simulateEndpointPreparationFailure) {
                failureCategory = ENDPOINT_PREPARATION_NAMED_CREDENTIAL_UPDATE_FAILED;
                throw new EndpointPreparationException();
            }

            ReadyEvidence readinessEvidence = getReadyEvidence();
            Boolean hasEverReachedReady =
                readinessEvidence.markerPresent == true ||
                readinessEvidence.legacyAvailableProofPresent == true;
            String baseUrl = normaliseEndpoint(
                URL.getOrgDomainUrl().toExternalForm()
            );
            EndpointPreparationGateway gateway = getEndpointPreparationGateway();
            ConnectApi.ExternalAuthIdentityProvider existingEaip = gateway.getEaip();
            if (existingEaip == null) {
                throw new EndpointPreparationException();
            }
            failureCategory = ENDPOINT_PREPARATION_NAMED_CREDENTIAL_GET_FAILED;
            ConnectApi.NamedCredential existingNamedCredential = gateway.getNamedCredential();
            if (existingNamedCredential == null) {
                throw new EndpointPreparationException();
            }

            Boolean eaipDiffers = !eaipEndpointsMatchCurrentOrg(
                existingEaip,
                baseUrl
            );
            Boolean namedCredentialDiffers = !endpointsMatch(
                existingNamedCredential.calloutUrl,
                baseUrl
            );
            if (!eaipDiffers && !namedCredentialDiffers) {
                return buildEndpointPreparationSuccessResult(baseUrl);
            }

            Boolean principalAuthenticated;
            if (eaipDiffers && !hasEverReachedReady) {
                failureCategory = ENDPOINT_PREPARATION_AUTHENTICATION_UNKNOWN;
                SetupMetadataSnapshot currentMetadata = getSetupMetadataGateway()
                    .inspectCurrentUserSetup();
                principalAuthenticated = currentMetadata == null
                    ? null
                    : currentMetadata.oauthConnectionVerified;
            }
            if (
                !canPrepareEndpointDifferences(
                    eaipDiffers,
                    namedCredentialDiffers,
                    hasEverReachedReady,
                    principalAuthenticated
                )
            ) {
                return buildEndpointPreparationFailureResult(
                    hasEverReachedReady
                        ? ENDPOINT_PREPARATION_READY_ALREADY_REACHED
                        : principalAuthenticated == true
                              ? ENDPOINT_PREPARATION_AUTHENTICATED_PROTECTED
                              : ENDPOINT_PREPARATION_AUTHENTICATION_UNKNOWN
                );
            }

            if (eaipDiffers) {
                failureCategory = ENDPOINT_PREPARATION_EAIP_UPDATE_FAILED;
                gateway.updateEaip(
                    buildEndpointPreparationEaipInput(baseUrl, existingEaip)
                );
            }
            if (namedCredentialDiffers) {
                failureCategory = ENDPOINT_PREPARATION_NAMED_CREDENTIAL_UPDATE_FAILED;
                gateway.updateNamedCredential(
                    buildEndpointPreparationNamedCredentialInput(
                        baseUrl,
                        existingNamedCredential
                    )
                );
            }

            return buildEndpointPreparationSuccessResult(
                baseUrl,
                namedCredentialDiffers
            );
        } catch (Exception ignoredEndpointPreparationException) {
            return buildEndpointPreparationFailureResult(failureCategory);
        }
    }

    @TestVisible
    private static String buildEndpointPreparationAuthorizeUrl(String baseUrl) {
        return baseUrl + '/services/oauth2/authorize';
    }

    @TestVisible
    private static String buildEndpointPreparationTokenUrl(String baseUrl) {
        return baseUrl + '/services/oauth2/token';
    }

    @TestVisible
    private static ConnectApi.ExternalAuthIdentityProviderInput buildEndpointPreparationEaipInput(
        String baseUrl,
        ConnectApi.ExternalAuthIdentityProvider source
    ) {
        ConnectApi.ExternalAuthIdentityProviderInput input = new ConnectApi.ExternalAuthIdentityProviderInput();
        input.fullName = source.fullName;
        input.label = source.label;
        input.description = source.description;
        input.authenticationProtocol = source.authenticationProtocol;
        input.authenticationFlow = source.authenticationFlow;
        input.clientAuthentication = source.clientAuthentication;
        input.authorizeUrl = buildEndpointPreparationAuthorizeUrl(baseUrl);
        input.tokenUrl = buildEndpointPreparationTokenUrl(baseUrl);
        input.standardExternalIdentityProvider = source.standardExternalIdentityProvider;
        input.userInfoUrl = source.userInfoUrl;

        input.parameters = new List<ConnectApi.ExternalAuthIdentityProviderParameterInput>();
        if (source.parameters != null) {
            for (
                ConnectApi.ExternalAuthIdentityProviderParameter sourceParameter : source.parameters
            ) {
                ConnectApi.ExternalAuthIdentityProviderParameterInput parameterInput = new ConnectApi.ExternalAuthIdentityProviderParameterInput();
                parameterInput.parameterName = sourceParameter.parameterName;
                parameterInput.parameterType = sourceParameter.parameterType;
                parameterInput.parameterValue = sourceParameter.parameterValue;
                parameterInput.sequenceNumber = sourceParameter.sequenceNumber;
                input.parameters.add(parameterInput);
            }
        }
        return input;
    }

    @TestVisible
    private static ConnectApi.NamedCredentialInput buildEndpointPreparationNamedCredentialInput(
        String baseUrl,
        ConnectApi.NamedCredential source
    ) {
        ConnectApi.NamedCredentialCalloutOptionsInput calloutOptions = new ConnectApi.NamedCredentialCalloutOptionsInput();
        calloutOptions.allowMergeFieldsInBody = source.calloutOptions.allowMergeFieldsInBody;
        calloutOptions.allowMergeFieldsInHeader = source.calloutOptions.allowMergeFieldsInHeader;
        calloutOptions.generateAuthorizationHeader = source.calloutOptions.generateAuthorizationHeader;

        ConnectApi.NamedCredentialInput input = new ConnectApi.NamedCredentialInput();
        input.developerName = source.developerName;
        input.masterLabel = source.masterLabel;
        input.description = source.description;
        input.type = source.type;
        input.calloutUrl = baseUrl;
        input.calloutOptions = calloutOptions;
        input.parameters = new List<ConnectApi.NamedCredentialParameterInput>();
        if (source.parameters != null) {
            for (
                ConnectApi.NamedCredentialParameter sourceParameter : source.parameters
            ) {
                ConnectApi.NamedCredentialParameterInput parameterInput = new ConnectApi.NamedCredentialParameterInput();
                parameterInput.parameterName = sourceParameter.parameterName;
                parameterInput.parameterType = sourceParameter.parameterType;
                parameterInput.parameterValue = normaliseNamedCredentialParameterValue(
                    sourceParameter.parameterName,
                    sourceParameter.parameterValue
                );
                input.parameters.add(parameterInput);
            }
        }
        input.externalCredentials = new List<ConnectApi.ExternalCredentialInput>();
        if (source.externalCredentials != null) {
            for (
                ConnectApi.ExternalCredential sourceExternalCredential : source.externalCredentials
            ) {
                ConnectApi.ExternalCredentialInput externalCredentialInput = new ConnectApi.ExternalCredentialInput();
                externalCredentialInput.developerName = sourceExternalCredential.developerName;
                input.externalCredentials.add(externalCredentialInput);
            }
        }
        return input;
    }

    @TestVisible
    private static String resolvePackageDeveloperName(String fullName) {
        if (
            !String.isBlank(fullName) &&
            fullName.startsWith(MANAGED_NAMESPACE_PREFIX)
        ) {
            return fullName.substring(MANAGED_NAMESPACE_PREFIX.length());
        }
        return fullName;
    }

    @TestVisible
    private static String normaliseNamedCredentialParameterValue(
        String parameterName,
        String parameterValue
    ) {
        if (
            parameterName != MANAGED_BY_NAMESPACE_PARAMETER ||
            parameterValue == null
        ) {
            return parameterValue;
        }

        String decodedValue = parameterValue;
        for (Integer decodeAttempt = 0; decodeAttempt < 2; decodeAttempt++) {
            decodedValue = decodedValue.unescapeHtml4();
            if (decodedValue == SUBSCRIBER_MODE_PARAMETER_VALUE) {
                return SUBSCRIBER_MODE_PARAMETER_VALUE;
            }
        }
        return parameterValue;
    }

    @TestVisible
    private static EndpointPreparationResult buildEndpointPreparationSuccessResult(
        String baseUrl
    ) {
        return buildEndpointPreparationSuccessResult(baseUrl, false);
    }

    private static EndpointPreparationResult buildEndpointPreparationSuccessResult(
        String baseUrl,
        Boolean namedCredentialUpdated
    ) {
        return new EndpointPreparationResult(
            true,
            ENDPOINT_PREPARATION_SUCCESS_MESSAGE,
            baseUrl,
            buildEndpointPreparationAuthorizeUrl(baseUrl),
            buildEndpointPreparationTokenUrl(baseUrl),
            null,
            namedCredentialUpdated
        );
    }

    @TestVisible
    private static EndpointPreparationResult buildEndpointPreparationFailureResult(
        String failureCategory
    ) {
        String message = failureCategory ==
            ENDPOINT_PREPARATION_AUTHENTICATED_PROTECTED
            ? ENDPOINT_PREPARATION_AUTHENTICATED_MESSAGE
            : failureCategory == ENDPOINT_PREPARATION_AUTHENTICATION_UNKNOWN
                  ? ENDPOINT_PREPARATION_AUTHENTICATION_UNKNOWN_MESSAGE
                  : ENDPOINT_PREPARATION_FAILURE_MESSAGE;
        return new EndpointPreparationResult(
            false,
            message,
            null,
            null,
            null,
            failureCategory,
            false
        );
    }

    public static PreflightResult checkSelfCalloutAccess() {
        if (Test.isRunningTest()) {
            checkSelfCalloutAccessInvocationCount++;
        }

        if (Test.isRunningTest() && testPreflightResult != null) {
            return cloneResult(testPreflightResult);
        }

        try {
            HttpRequest request = new HttpRequest();
            request.setMethod('GET');
            request.setEndpoint(
                SecuritySelfCalloutEndpoint.calloutPrefix() +
                    TOOLING_QUERY_PATH +
                    encodeToolingQuery(PREFLIGHT_QUERY)
            );
            request.setTimeout(20000);

            HttpResponse response = new Http().send(request);
            return classifyResponse(response);
        } catch (Exception ex) {
            return classifyException(ex);
        }
    }

    public static PreflightResult copyResult(PreflightResult source) {
        return cloneResult(source);
    }

    public static SetupReadinessResult getSetupReadiness(
        Boolean canPerformSetupActions,
        Boolean scanAuthorised
    ) {
        ReadyEvidence evidence = getReadyEvidence();
        Boolean hasEverReachedReady =
            evidence.markerPresent == true ||
            evidence.legacyAvailableProofPresent == true;
        SetupMetadataSnapshot metadata = canPerformSetupActions == true
            ? inspectSetupMetadata()
            : new SetupMetadataSnapshot();
        return buildReadinessResult(
            metadata,
            hasEverReachedReady,
            scanAuthorised,
            canPerformSetupActions,
            null,
            evidence.connectionAttentionPresent == true
        );
    }

    public static SetupReadinessResult verifySetupReadiness(
        Boolean canPerformSetupActions,
        Boolean scanAuthorised
    ) {
        if (canPerformSetupActions != true) {
            return getSetupReadiness(false, scanAuthorised);
        }

        ReadyEvidence evidence = getReadyEvidence();
        Boolean hasEverReachedReady =
            evidence.markerPresent == true ||
            evidence.legacyAvailableProofPresent == true;
        SetupMetadataSnapshot metadata = inspectSetupMetadata();
        PreflightResult preflightResult = checkSelfCalloutAccess();
        if (preflightResult.available == true) {
            if (metadata.endpointMatchesCurrentOrg == false) {
                SetupReadinessResult wrongOrgEndpoint = fixedReadinessResult(
                    hasEverReachedReady == true
                        ? SETUP_STATE_CONNECTION_ATTENTION
                        : SETUP_STATE_SETUP_REQUIRED,
                    hasEverReachedReady,
                    scanAuthorised,
                    canPerformSetupActions,
                    metadata,
                    preflightResult
                );
                wrongOrgEndpoint.message = WRONG_ORG_ENDPOINT_MESSAGE;
                wrongOrgEndpoint.toolingConnectionStatus = 'Setup attention required';
                return wrongOrgEndpoint;
            }

            Boolean connectionStatePersisted = persistLiveConnectionState(
                preflightResult,
                hasEverReachedReady
            );
            if (connectionStatePersisted) {
                return buildReadinessResult(
                    metadata,
                    true,
                    scanAuthorised,
                    canPerformSetupActions,
                    preflightResult,
                    false
                );
            }

            SetupReadinessResult persistenceFailure = fixedReadinessResult(
                hasEverReachedReady == true
                    ? SETUP_STATE_CONNECTION_ATTENTION
                    : SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                hasEverReachedReady,
                scanAuthorised,
                canPerformSetupActions,
                metadata,
                preflightResult
            );
            persistenceFailure.message = READINESS_STATE_SAVE_FAILED_MESSAGE;
            return persistenceFailure;
        }

        if (hasEverReachedReady == true) {
            persistLiveConnectionState(preflightResult, true);
        }

        return buildReadinessResult(
            metadata,
            hasEverReachedReady,
            scanAuthorised,
            canPerformSetupActions,
            preflightResult,
            false
        );
    }

    public static Boolean hasEverReachedReadyForScanStart() {
        if (Test.isRunningTest() && hasEverReachedReadyOverride != null) {
            return hasEverReachedReadyOverride;
        }

        ReadyEvidence evidence = readReadyEvidence();
        if (evidence.markerPresent == true) {
            return true;
        }

        return evidence.legacyAvailableProofPresent == true &&
            persistReadyMarkerIfNeeded();
    }

    public static void persistSetupStatusDetail(
        Id securityScanId,
        PreflightResult preflightResult
    ) {
        if (securityScanId == null || preflightResult == null) {
            return;
        }

        Security_Scan__c scanRecord = [
            SELECT Id, ScanDate__c, RetainUntil__c, Source_Org__c
            FROM Security_Scan__c
            WHERE Id = :securityScanId
            WITH USER_MODE
            LIMIT 1
        ];

        Security_Scan_Detail__c detail = buildSetupStatusDetail(
            scanRecord,
            cloneResult(preflightResult)
        );

        List<Security_Scan_Detail__c> existingRows = [
            SELECT Id
            FROM Security_Scan_Detail__c
            WHERE
                SecurityScan__c = :securityScanId
                AND DetailKey__c = :detail.DetailKey__c
            WITH USER_MODE
            LIMIT 1
        ];

        if (existingRows.isEmpty()) {
            Database.insert(detail, AccessLevel.USER_MODE);
        } else {
            detail.Id = existingRows[0].Id;
            Database.update(detail, AccessLevel.USER_MODE);
        }

        if (preflightResult.available == true) {
            ReadyEvidence evidence = getReadyEvidence();
            persistLiveConnectionState(
                preflightResult,
                evidence.markerPresent == true ||
                    evidence.legacyAvailableProofPresent == true
            );
        } else {
            ReadyEvidence evidence = getReadyEvidence();
            Boolean hasEverReachedReady =
                evidence.markerPresent == true ||
                evidence.legacyAvailableProofPresent == true;
            if (hasEverReachedReady == true) {
                persistLiveConnectionState(preflightResult, true);
            }
        }
    }

    private static SetupMetadataSnapshot inspectSetupMetadata() {
        if (Test.isRunningTest()) {
            setupMetadataGatewayInvocationCount++;
        }

        try {
            SetupMetadataSnapshot snapshot = getSetupMetadataGateway()
                .inspectCurrentUserSetup();
            return snapshot == null ? new SetupMetadataSnapshot() : snapshot;
        } catch (Exception ignoredMetadataException) {
            return new SetupMetadataSnapshot();
        }
    }

    private static SetupReadinessResult buildReadinessResult(
        SetupMetadataSnapshot metadata,
        Boolean hasEverReachedReady,
        Boolean scanAuthorised,
        Boolean canPerformSetupActions,
        PreflightResult preflightResult,
        Boolean persistedConnectionAttention
    ) {
        SetupMetadataSnapshot safeMetadata = metadata == null
            ? new SetupMetadataSnapshot()
            : metadata;

        if (hasEverReachedReady == true) {
            Boolean connectionNeedsAttention =
                (preflightResult != null &&
                preflightResult.available != true) ||
                persistedConnectionAttention == true;
            return fixedReadinessResult(
                connectionNeedsAttention
                    ? SETUP_STATE_CONNECTION_ATTENTION
                    : SETUP_STATE_READY,
                true,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                preflightResult
            );
        }

        if (
            preflightResult != null &&
            preflightResult.classification == CLASSIFICATION_CALLOUT_DISABLED
        ) {
            return fixedReadinessResult(
                SETUP_STATE_CALLOUT_ENABLE_REQUIRED,
                false,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                preflightResult
            );
        }

        if (
            preflightResult != null &&
            preflightResult.classification ==
            CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS
        ) {
            return fixedReadinessResult(
                SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                false,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                preflightResult
            );
        }

        if (
            preflightResult != null &&
            (preflightResult.unauthorised == true ||
            preflightResult.classification ==
            CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED)
        ) {
            return fixedReadinessResult(
                SETUP_STATE_AUTHENTICATION_REQUIRED,
                false,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                preflightResult
            );
        }

        if (
            preflightResult != null &&
            (preflightResult.setupMissing == true ||
            preflightResult.classification ==
            CLASSIFICATION_NAMED_CREDENTIAL_MISSING)
        ) {
            return fixedReadinessResult(
                SETUP_STATE_SETUP_REQUIRED,
                false,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                preflightResult
            );
        }

        if (preflightResult != null) {
            return fixedReadinessResult(
                SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                false,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                preflightResult
            );
        }

        if (
            safeMetadata.namedCredentialPresent == false ||
            safeMetadata.externalCredentialPresent == false
        ) {
            return fixedReadinessResult(
                SETUP_STATE_SETUP_REQUIRED,
                false,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                null
            );
        }

        if (safeMetadata.endpointUsesPackagedPlaceholder == true) {
            return fixedReadinessResult(
                SETUP_STATE_INSTALLED,
                false,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                null
            );
        }

        if (safeMetadata.endpointMatchesCurrentOrg != true) {
            return fixedReadinessResult(
                SETUP_STATE_SETUP_REQUIRED,
                false,
                scanAuthorised,
                canPerformSetupActions,
                safeMetadata,
                null
            );
        }

        String nextState = safeMetadata.calloutsEnabled != true
            ? SETUP_STATE_CALLOUT_ENABLE_REQUIRED
            : safeMetadata.oauthConnectionVerified != true
                  ? SETUP_STATE_AUTHENTICATION_REQUIRED
                  : SETUP_STATE_TOOLING_SMOKE_REQUIRED;
        return fixedReadinessResult(
            nextState,
            false,
            scanAuthorised,
            canPerformSetupActions,
            safeMetadata,
            null
        );
    }

    private static SetupReadinessResult fixedReadinessResult(
        String state,
        Boolean hasEverReachedReady,
        Boolean scanAuthorised,
        Boolean canPerformSetupActions,
        SetupMetadataSnapshot metadata,
        PreflightResult preflightResult
    ) {
        SetupReadinessResult result = new SetupReadinessResult();
        result.state = state;
        result.message = messageForState(state);
        result.hasEverReachedReady = hasEverReachedReady == true;
        result.runScanAvailable =
            scanAuthorised == true &&
            hasEverReachedReady == true;
        result.canPerformSetupActions = canPerformSetupActions == true;
        result.eaipCallbackUrl = canPerformSetupActions == true
            ? metadata.eaipCallbackUrl
            : null;
        result.eaipSetupUrl = canPerformSetupActions == true
            ? metadata.eaipSetupUrl
            : null;
        result.namedCredentialSetupUrl = canPerformSetupActions == true
            ? metadata.namedCredentialSetupUrl
            : null;
        result.eaipStatusMessage = canPerformSetupActions == true
            ? metadata.eaipStatusMessage
            : null;
        result.calloutStatusMessage = canPerformSetupActions == true &&
            metadata.calloutsEnabled == null
            ? 'Salesforce could not confirm the Named Credential callout status. Review Setup access and recheck status.'
            : null;
        result.authenticationStatusMessage = canPerformSetupActions == true &&
            metadata.oauthConnectionVerified == null
            ? 'Salesforce could not confirm authentication for the expected Named Principal. The platform status is unavailable, unknown or inconsistent; review the External Credential and recheck status.'
            : null;
        result.packageComponentsStatus = resolvePackageComponentsStatus(
            metadata,
            canPerformSetupActions
        );
        result.endpointStatus = resolveEndpointStatus(
            metadata,
            canPerformSetupActions
        );
        result.endpointPreparationAvailable =
            canPerformSetupActions == true &&
            metadata.namedCredentialPresent == true &&
            metadata.externalCredentialPresent == true &&
            metadata.namedCredentialEndpointMatchesCurrentOrg != null &&
            metadata.eaipEndpointsMatchCurrentOrg != null &&
            canPrepareEndpointDifferences(
                metadata.eaipEndpointsMatchCurrentOrg == false,
                metadata.namedCredentialEndpointMatchesCurrentOrg == false,
                hasEverReachedReady,
                metadata.oauthConnectionVerified
            );
        result.calloutEnableStatus = resolveCalloutEnableStatus(
            metadata,
            preflightResult
        );
        result.principalAccessStatus = resolvePrincipalAccessStatus(
            canPerformSetupActions
        );
        result.oauthAuthenticationStatus = resolveOauthStatus(
            metadata,
            preflightResult
        );
        result.toolingConnectionStatus = resolveToolingConnectionStatus(
            state,
            hasEverReachedReady,
            preflightResult
        );
        result.toolingClassification = preflightResult == null
            ? null
            : preflightResult.classification;
        result.verificationAttempted = preflightResult != null;
        result.verificationRetryAvailable = isRetryablePreflightResult(
            preflightResult
        );
        if (preflightResult != null && preflightResult.available != true) {
            result.message = messageForVerificationFailure(preflightResult);
        }
        if (
            state == SETUP_STATE_READY &&
            preflightResult != null &&
            preflightResult.available == true
        ) {
            result.message = 'The Tooling connection is currently verified and scan start is available to authorised users.';
        }
        return result;
    }

    private static String resolvePackageComponentsStatus(
        SetupMetadataSnapshot metadata,
        Boolean canPerformSetupActions
    ) {
        if (canPerformSetupActions != true) {
            return 'Managed by Security Observatory Admin';
        }
        if (
            metadata.namedCredentialPresent == true &&
            metadata.externalCredentialPresent == true
        ) {
            return 'Present';
        }
        if (
            metadata.namedCredentialPresent == false ||
            metadata.externalCredentialPresent == false
        ) {
            return 'Problem';
        }
        return CHECKLIST_NOT_INSPECTED_STATUS;
    }

    private static String resolveEndpointStatus(
        SetupMetadataSnapshot metadata,
        Boolean canPerformSetupActions
    ) {
        if (canPerformSetupActions != true) {
            return 'Managed by Security Observatory Admin';
        }
        if (metadata.endpointMatchesCurrentOrg == true) {
            return 'Configured';
        }
        if (metadata.endpointMatchesCurrentOrg == false) {
            return 'Problem';
        }
        return CHECKLIST_NOT_INSPECTED_STATUS;
    }

    private static String resolveCalloutEnableStatus(
        SetupMetadataSnapshot metadata,
        PreflightResult preflightResult
    ) {
        if (metadata.calloutsEnabled == true) {
            return 'Enabled';
        }
        if (metadata.calloutsEnabled == false) {
            return 'Action required';
        }
        return preflightResult == null
            ? CHECKLIST_NOT_CHECKED_STATUS
            : CHECKLIST_UNKNOWN_STATUS;
    }

    private static String resolvePrincipalAccessStatus(
        Boolean canPerformSetupActions
    ) {
        if (canPerformSetupActions != true) {
            return 'Managed by Security Observatory Admin';
        }
        return 'Included with Security Observatory Admin';
    }

    private static String resolveOauthStatus(
        SetupMetadataSnapshot metadata,
        PreflightResult preflightResult
    ) {
        if (metadata.oauthConnectionVerified == true) {
            return CHECKLIST_AUTHENTICATED_STATUS;
        }
        if (metadata.oauthConnectionVerified == false) {
            return 'Action required';
        }
        return preflightResult == null
            ? CHECKLIST_NOT_CHECKED_STATUS
            : CHECKLIST_UNKNOWN_STATUS;
    }

    private static String resolveToolingConnectionStatus(
        String state,
        Boolean hasEverReachedReady,
        PreflightResult preflightResult
    ) {
        if (preflightResult != null && preflightResult.available == true) {
            return 'Verified';
        }
        if (preflightResult != null) {
            return isRetryablePreflightResult(preflightResult)
                ? 'Connection unavailable'
                : 'Needs attention';
        }
        if (state == SETUP_STATE_CONNECTION_ATTENTION) {
            return 'Needs attention';
        }
        if (hasEverReachedReady == true) {
            return CHECKLIST_PREVIOUSLY_VERIFIED_STATUS;
        }
        return CHECKLIST_NOT_CHECKED_STATUS;
    }

    private static String messageForState(String state) {
        if (state == SETUP_STATE_INSTALLED) {
            return 'Security Observatory is installed. Complete the current-org self-callout setup before running a scan.';
        }
        if (state == SETUP_STATE_CALLOUT_ENABLE_REQUIRED) {
            return CALLOUT_ENABLE_REQUIRED_MESSAGE;
        }
        if (state == SETUP_STATE_AUTHENTICATION_REQUIRED) {
            return AUTHENTICATION_REQUIRED_MESSAGE;
        }
        if (state == SETUP_STATE_TOOLING_SMOKE_REQUIRED) {
            return 'Verify the Tooling connection before running the first scan.';
        }
        if (state == SETUP_STATE_READY) {
            return 'This installation was previously verified. Current Tooling connection health has not been checked in this dashboard response.';
        }
        if (state == SETUP_STATE_CONNECTION_ATTENTION) {
            return 'The Tooling connection needs attention. Previously verified installations can continue scanning with truthful unavailable evidence.';
        }
        return 'Complete the packaged self-callout setup in Salesforce Setup before running a scan.';
    }

    private static String messageForVerificationFailure(
        PreflightResult preflightResult
    ) {
        if (preflightResult == null) {
            return CONNECTION_CHECK_FAILED_MESSAGE;
        }
        if (preflightResult.classification == CLASSIFICATION_CALLOUT_DISABLED) {
            return CALLOUT_ENABLE_REQUIRED_MESSAGE;
        }
        if (
            preflightResult.classification ==
            CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS
        ) {
            return PERMISSION_ATTENTION_MESSAGE;
        }
        if (
            preflightResult.unauthorised == true ||
            preflightResult.classification ==
            CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
        ) {
            return AUTHENTICATION_REQUIRED_MESSAGE;
        }
        if (
            preflightResult.classification ==
            CLASSIFICATION_NAMED_CREDENTIAL_MISSING
        ) {
            return 'Open Named Credentials and confirm Security_Observatory_Self and Security_Observatory_Self_EC are installed and visible before trying again.';
        }
        if (isRetryablePreflightResult(preflightResult)) {
            return CONNECTION_UNAVAILABLE_MESSAGE;
        }
        if (
            preflightResult.errorCategory == ERROR_CATEGORY_UNEXPECTED_RESPONSE
        ) {
            return UNEXPECTED_RESPONSE_MESSAGE;
        }
        return CONNECTION_CHECK_FAILED_MESSAGE;
    }

    private static Boolean isRetryablePreflightResult(
        PreflightResult preflightResult
    ) {
        if (preflightResult == null || preflightResult.available == true) {
            return false;
        }
        return preflightResult.errorCategory ==
            ERROR_CATEGORY_CONNECTION_UNAVAILABLE ||
            isRetryableHttpStatus(preflightResult.httpStatusCode);
    }

    private static ReadyEvidence getReadyEvidence() {
        if (Test.isRunningTest() && hasEverReachedReadyOverride != null) {
            ReadyEvidence testEvidence = new ReadyEvidence();
            testEvidence.markerPresent = hasEverReachedReadyOverride;
            testEvidence.connectionAttentionPresent =
                connectionAttentionOverride == true;
            return testEvidence;
        }

        return readReadyEvidence();
    }

    private static ReadyEvidence readReadyEvidence() {
        ReadyEvidence evidence = new ReadyEvidence();
        Id currentSourceOrgId;
        if (!canReadReadyMarker()) {
            return evidence;
        }

        try {
            List<Security_Source_Org__c> sourceOrgs = [
                SELECT
                    Id,
                    Tooling_Connection_Verified_At__c,
                    Tooling_Connection_Attention_At__c
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :UserInfo.getOrganizationId()
                WITH USER_MODE
                LIMIT 2
            ];
            if (sourceOrgs.size() > 1) {
                return evidence;
            }
            if (sourceOrgs.isEmpty()) {
                return evidence;
            }
            currentSourceOrgId = sourceOrgs[0].Id;
            evidence.markerPresent =
                sourceOrgs[0].Tooling_Connection_Verified_At__c != null;
            evidence.connectionAttentionPresent =
                sourceOrgs[0].Tooling_Connection_Attention_At__c != null;
        } catch (Exception ignoredMarkerReadException) {
            return evidence;
        }

        if (evidence.markerPresent == true) {
            return evidence;
        }

        if (!canReadLegacyReadyEvidence()) {
            return evidence;
        }

        try {
            evidence.legacyAvailableProofPresent = ![
                    SELECT Id
                    FROM Security_Scan_Detail__c
                    WHERE
                        MetricKey__c = :LEGACY_READY_METRIC_KEY
                        AND Status__c = :LEGACY_READY_STATUS
                        AND Source_Org__c = :currentSourceOrgId
                    WITH USER_MODE
                    LIMIT 1
                ]
                .isEmpty();
        } catch (Exception ignoredLegacyReadException) {
            evidence.legacyAvailableProofPresent = false;
        }
        return evidence;
    }

    private static Boolean persistLiveConnectionState(
        PreflightResult preflightResult,
        Boolean hasEverReachedReady
    ) {
        if (Test.isRunningTest() && persistReadyMarkerOverride != null) {
            return persistReadyMarkerOverride;
        }
        if (preflightResult == null) {
            return false;
        }
        if (preflightResult.available != true && hasEverReachedReady != true) {
            return true;
        }
        if (!canWriteConnectionState()) {
            return false;
        }

        try {
            List<Security_Source_Org__c> sourceOrgs = [
                SELECT
                    Id,
                    Tooling_Connection_Verified_At__c,
                    Tooling_Connection_Attention_At__c
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :UserInfo.getOrganizationId()
                WITH USER_MODE
                LIMIT 2
            ];
            if (sourceOrgs.size() > 1) {
                return false;
            }

            Id sourceOrgId;
            Datetime verifiedAt;
            Datetime attentionAt;
            if (sourceOrgs.isEmpty()) {
                if (preflightResult.available != true) {
                    return false;
                }
                sourceOrgId = SecuritySourceOrgService.getOrCreateLocalSourceOrgUserMode();
            } else {
                sourceOrgId = sourceOrgs[0].Id;
                verifiedAt = sourceOrgs[0].Tooling_Connection_Verified_At__c;
                attentionAt = sourceOrgs[0].Tooling_Connection_Attention_At__c;
            }

            if (preflightResult.available == true) {
                if (verifiedAt != null && attentionAt == null) {
                    return true;
                }
                Security_Source_Org__c successUpdate = new Security_Source_Org__c(
                    Id = sourceOrgId,
                    Tooling_Connection_Attention_At__c = null
                );
                if (verifiedAt == null) {
                    successUpdate.Tooling_Connection_Verified_At__c = System.now();
                }
                return updateConnectionStateUserMode(successUpdate);
            }

            if (verifiedAt == null) {
                if (!persistReadyMarkerIfNeeded()) {
                    return false;
                }
                sourceOrgs = [
                    SELECT Id, Tooling_Connection_Verified_At__c
                    FROM Security_Source_Org__c
                    WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    WITH USER_MODE
                    LIMIT 2
                ];
                if (
                    sourceOrgs.size() != 1 ||
                    sourceOrgs[0].Tooling_Connection_Verified_At__c == null
                ) {
                    return false;
                }
                sourceOrgId = sourceOrgs[0].Id;
            }

            return updateConnectionStateUserMode(
                new Security_Source_Org__c(
                    Id = sourceOrgId,
                    Tooling_Connection_Attention_At__c = System.now()
                )
            );
        } catch (Exception ignoredConnectionStateWriteException) {
            return false;
        }
    }

    private static Boolean persistReadyMarkerIfNeeded() {
        if (Test.isRunningTest() && persistReadyMarkerOverride != null) {
            return persistReadyMarkerOverride;
        }

        if (!canWriteReadyMarker()) {
            return false;
        }

        try {
            List<Security_Source_Org__c> sourceOrgs = [
                SELECT Id, Tooling_Connection_Verified_At__c
                FROM Security_Source_Org__c
                WHERE Org_Id__c = :UserInfo.getOrganizationId()
                WITH USER_MODE
                LIMIT 2
            ];
            if (sourceOrgs.size() > 1) {
                return false;
            }
            if (
                !sourceOrgs.isEmpty() &&
                sourceOrgs[0].Tooling_Connection_Verified_At__c != null
            ) {
                return true;
            }

            Id sourceOrgId = sourceOrgs.isEmpty()
                ? SecuritySourceOrgService.getOrCreateLocalSourceOrgUserMode()
                : sourceOrgs[0].Id;
            return updateConnectionStateUserMode(
                new Security_Source_Org__c(
                    Id = sourceOrgId,
                    Tooling_Connection_Verified_At__c = System.now()
                )
            );
        } catch (Exception ignoredMarkerWriteException) {
            return false;
        }
    }

    private static Boolean updateConnectionStateUserMode(
        Security_Source_Org__c sourceOrgUpdate
    ) {
        Database.SaveResult[] updateResults = Database.update(
            new List<Security_Source_Org__c>{ sourceOrgUpdate },
            false,
            AccessLevel.USER_MODE
        );
        return updateResults.size() == 1 && updateResults[0].isSuccess();
    }

    private static Boolean canReadReadyMarker() {
        Schema.DescribeSObjectResult sourceOrgDescribe = Security_Source_Org__c.SObjectType.getDescribe();
        return sourceOrgDescribe.isAccessible() &&
            Security_Source_Org__c.Org_Id__c.getDescribe().isAccessible() &&
            Security_Source_Org__c.Tooling_Connection_Verified_At__c.getDescribe()
                .isAccessible() &&
            Security_Source_Org__c.Tooling_Connection_Attention_At__c.getDescribe()
                .isAccessible();
    }

    private static Boolean canReadLegacyReadyEvidence() {
        Schema.DescribeSObjectResult detailDescribe = Security_Scan_Detail__c.SObjectType.getDescribe();
        return detailDescribe.isAccessible() &&
            Security_Scan_Detail__c.MetricKey__c.getDescribe().isAccessible() &&
            Security_Scan_Detail__c.Status__c.getDescribe().isAccessible() &&
            Security_Scan_Detail__c.LastObservedAt__c.getDescribe()
                .isAccessible() &&
            Security_Scan_Detail__c.Source_Org__c.getDescribe().isAccessible();
    }

    private static Boolean canWriteReadyMarker() {
        return canReadReadyMarker() &&
            Security_Source_Org__c.SObjectType.getDescribe().isUpdateable() &&
            Security_Source_Org__c.Tooling_Connection_Verified_At__c.getDescribe()
                .isUpdateable();
    }

    private static Boolean canWriteConnectionState() {
        return canWriteReadyMarker() &&
            Security_Source_Org__c.Tooling_Connection_Attention_At__c.getDescribe()
                .isUpdateable();
    }

    private static SetupMetadataGateway getSetupMetadataGateway() {
        if (setupMetadataGateway == null) {
            setupMetadataGateway = new SetupMetadataGateway();
        }
        return setupMetadataGateway;
    }

    private static EndpointPreparationGateway getEndpointPreparationGateway() {
        if (endpointPreparationGateway == null) {
            endpointPreparationGateway = new EndpointPreparationGateway();
        }
        return endpointPreparationGateway;
    }

    private static Boolean eaipEndpointsMatchCurrentOrg(
        ConnectApi.ExternalAuthIdentityProvider source,
        String baseUrl
    ) {
        return source != null &&
            endpointsMatch(
                source.authorizeUrl,
                buildEndpointPreparationAuthorizeUrl(baseUrl)
            ) &&
            endpointsMatch(
                source.tokenUrl,
                buildEndpointPreparationTokenUrl(baseUrl)
            );
    }

    private static Boolean canPrepareEndpointDifferences(
        Boolean eaipDiffers,
        Boolean namedCredentialDiffers,
        Boolean hasEverReachedReady,
        Boolean principalAuthenticated
    ) {
        if (eaipDiffers == true) {
            return hasEverReachedReady != true &&
                principalAuthenticated == false;
        }
        return namedCredentialDiffers == true;
    }

    private static Boolean endpointsMatch(
        String configuredEndpoint,
        String currentOrgEndpoint
    ) {
        String configured = normaliseEndpoint(configuredEndpoint);
        String currentOrg = normaliseEndpoint(currentOrgEndpoint);
        return !String.isBlank(configured) &&
            !String.isBlank(currentOrg) &&
            configured.equalsIgnoreCase(currentOrg);
    }

    @TestVisible
    private static String normaliseEndpoint(String endpoint) {
        if (String.isBlank(endpoint)) {
            return null;
        }

        String normalisedEndpoint = endpoint.trim();
        while (normalisedEndpoint.endsWith('/')) {
            normalisedEndpoint = normalisedEndpoint.substring(
                0,
                normalisedEndpoint.length() - 1
            );
        }
        return normalisedEndpoint;
    }

    private static PreflightResult classifyResponse(HttpResponse response) {
        if (response == null) {
            return unavailableResult(
                CLASSIFICATION_UNKNOWN,
                ERROR_CATEGORY_UNKNOWN,
                null,
                'Security_Observatory_Self preflight could not determine Tooling API availability safely. Review the Named Credential, Security Observatory Admin access, and External Credential principal authentication before relying on Tooling API evidence.'
            );
        }

        Integer statusCode = response.getStatusCode();

        if (statusCode == 401) {
            return unavailableResult(
                CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
                ERROR_CATEGORY_AUTHORISATION_MISSING,
                statusCode,
                'Security_Observatory_Self is not authorised. Confirm Security Observatory Admin is assigned, re-authenticate the Security_Observatory_Self_Principal External Credential principal, then rerun the scan.'
            );
        }

        if (statusCode == 403) {
            return unavailableResult(
                CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS,
                ERROR_CATEGORY_INSUFFICIENT_ACCESS,
                statusCode,
                'Security_Observatory_Self lacks access for the safe Tooling API preflight. Confirm Security Observatory Admin is assigned and review Tooling API access, then rerun the scan.'
            );
        }

        if (statusCode < 200 || statusCode > 299) {
            return unavailableResult(
                CLASSIFICATION_UNAVAILABLE,
                isRetryableHttpStatus(statusCode)
                    ? ERROR_CATEGORY_CONNECTION_UNAVAILABLE
                    : ERROR_CATEGORY_CALLOUT_FAILURE,
                statusCode,
                'Tooling API self-callout preflight failed with HTTP ' +
                    String.valueOf(statusCode) +
                    '. Review Security_Observatory_Self Named Credential, Security Observatory Admin access, and External Credential principal authentication, then rerun the scan.'
            );
        }

        try {
            Object payload = JSON.deserializeUntyped(response.getBody());

            if (
                !(payload instanceof Map<String, Object>) ||
                !isExpectedToolingQueryPayload((Map<String, Object>) payload)
            ) {
                return unavailableResult(
                    CLASSIFICATION_UNAVAILABLE,
                    ERROR_CATEGORY_UNEXPECTED_RESPONSE,
                    statusCode,
                    'Tooling API self-callout preflight returned an unexpected response shape. Review Security_Observatory_Self setup before relying on Tooling API evidence.'
                );
            }
        } catch (Exception parseException) {
            return unavailableResult(
                CLASSIFICATION_UNAVAILABLE,
                ERROR_CATEGORY_UNEXPECTED_RESPONSE,
                statusCode,
                'Tooling API self-callout preflight returned a response that could not be parsed safely. Review Security_Observatory_Self setup before relying on Tooling API evidence.'
            );
        }

        PreflightResult result = baseResult();
        result.available = true;
        result.unavailable = false;
        result.setupMissing = false;
        result.unauthorised = false;
        result.classification = CLASSIFICATION_AVAILABLE;
        result.errorCategory = ERROR_CATEGORY_READY;
        result.httpStatusCode = statusCode;
        result.safeMessage = 'Tooling API self-callout preflight is available through Security_Observatory_Self.';
        return result;
    }

    private static PreflightResult classifyException(Exception ex) {
        String message = normalise(ex == null ? null : ex.getMessage());

        if (isCalloutDisabledMessage(message)) {
            return unavailableResult(
                CLASSIFICATION_CALLOUT_DISABLED,
                ERROR_CATEGORY_SETUP_MISSING,
                null,
                'Callouts are disabled for Security_Observatory_Self. Enable callouts in Salesforce Setup, then verify the Tooling connection.'
            );
        }

        if (isNamedCredentialMissingMessage(message)) {
            return unavailableResult(
                CLASSIFICATION_NAMED_CREDENTIAL_MISSING,
                ERROR_CATEGORY_SETUP_MISSING,
                null,
                'Security_Observatory_Self is not configured or not visible. Configure the Named Credential, assign Security Observatory Admin, and authenticate the Security_Observatory_Self_Principal External Credential principal, then rerun the scan.'
            );
        }

        if (isUnauthorisedMessage(message)) {
            return unavailableResult(
                CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
                ERROR_CATEGORY_AUTHORISATION_MISSING,
                null,
                'Security_Observatory_Self is not authorised. Confirm Security Observatory Admin is assigned, re-authenticate the Security_Observatory_Self_Principal External Credential principal, then rerun the scan.'
            );
        }

        if (isForbiddenMessage(message)) {
            return unavailableResult(
                CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS,
                ERROR_CATEGORY_INSUFFICIENT_ACCESS,
                null,
                'Security_Observatory_Self lacks access for the safe Tooling API preflight. Confirm Security Observatory Admin is assigned and review Tooling API access, then rerun the scan.'
            );
        }

        Boolean retryableConnectionFailure = isRetryableConnectionMessage(
            message
        );
        return unavailableResult(
            CLASSIFICATION_UNAVAILABLE,
            retryableConnectionFailure
                ? ERROR_CATEGORY_CONNECTION_UNAVAILABLE
                : ERROR_CATEGORY_CALLOUT_FAILURE,
            null,
            retryableConnectionFailure
                ? 'Tooling API evidence is temporarily unavailable because the self-callout connection could not be reached. Retry after checking Salesforce service and network availability.'
                : 'Tooling API evidence is unavailable because the Security Observatory self-callout is not configured, authorised, or reachable in this org. Review Security_Observatory_Self setup, then rerun the scan.'
        );
    }

    private static PreflightResult unavailableResult(
        String classification,
        String errorCategory,
        Integer httpStatusCode,
        String safeMessage
    ) {
        PreflightResult result = baseResult();
        result.available = false;
        result.unavailable = true;
        result.setupMissing =
            classification == CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
        result.unauthorised =
            classification == CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED ||
            classification == CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS;
        result.classification = classification;
        result.errorCategory = errorCategory;
        result.httpStatusCode = httpStatusCode;
        result.safeMessage = sanitiseText(safeMessage);
        return result;
    }

    private static PreflightResult baseResult() {
        PreflightResult result = new PreflightResult();
        result.namedCredentialDeveloperName = NAMED_CREDENTIAL_DEVELOPER_NAME;
        return result;
    }

    private static PreflightResult cloneResult(PreflightResult source) {
        if (source == null) {
            return unavailableResult(
                CLASSIFICATION_UNKNOWN,
                ERROR_CATEGORY_UNKNOWN,
                null,
                'Security_Observatory_Self preflight could not determine Tooling API availability safely. Review setup before relying on Tooling API evidence.'
            );
        }

        PreflightResult result = baseResult();
        result.available = source.available;
        result.unavailable = source.unavailable;
        result.setupMissing = source.setupMissing;
        result.unauthorised = source.unauthorised;
        result.classification = source.classification;
        result.errorCategory = source.errorCategory;
        result.httpStatusCode = source.httpStatusCode;
        result.safeMessage = sanitiseText(source.safeMessage);
        result.namedCredentialDeveloperName = String.isBlank(
                source.namedCredentialDeveloperName
            )
            ? NAMED_CREDENTIAL_DEVELOPER_NAME
            : sanitiseText(source.namedCredentialDeveloperName);
        return result;
    }

    private static Security_Scan_Detail__c buildSetupStatusDetail(
        Security_Scan__c scanRecord,
        PreflightResult preflightResult
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanRecord.Id;
        detail.DetailKey__c =
            'tooling_preflight_status:' + String.valueOf(scanRecord.Id);
        detail.Section__c = 'Tooling API Setup';
        detail.MetricKey__c = 'tooling_api.self_callout.status';
        detail.DetailType__c = 'Tooling API Setup Status';
        detail.SourceObjectApiName__c = 'NamedCredential';
        detail.SourceRecordName__c = NAMED_CREDENTIAL_DEVELOPER_NAME;
        detail.Status__c = preflightResult.available == true
            ? 'Available'
            : 'Unavailable';
        detail.ApiType__c = sanitiseStatusToken(preflightResult.classification);
        detail.Platform__c = preflightResult.available == true
            ? 'source_available'
            : 'dependency_unavailable';
        detail.Evidence__c = buildSetupStatusEvidence(preflightResult);
        detail.Recommendation__c = 'Review Security_Observatory_Self setup before relying on Tooling API evidence. This recommendation is advisory; the Observatory does not change org configuration.';
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = System.now();
        detail.RetainUntil__c = scanRecord.RetainUntil__c == null
            ? Date.today().addDays(365)
            : scanRecord.RetainUntil__c;
        detail.Source_Org__c = scanRecord.Source_Org__c;
        return detail;
    }

    private static String buildSetupStatusEvidence(
        PreflightResult preflightResult
    ) {
        List<String> evidenceParts = new List<String>{
            'Tooling API setup status. Setup=Security_Observatory_Self.'
        };
        evidenceParts.add(
            'Classification=' +
                sanitiseStatusToken(preflightResult.classification) +
                '.'
        );
        evidenceParts.add(
            'Status=' +
                (preflightResult.available == true
                    ? 'Available'
                    : 'Unavailable') +
                '.'
        );
        if (preflightResult.httpStatusCode != null) {
            evidenceParts.add(
                'HTTP status=' +
                    String.valueOf(preflightResult.httpStatusCode) +
                    '.'
            );
        }
        return String.join(evidenceParts, ' ').left(30000);
    }

    private static String sanitiseStatusToken(String value) {
        if (String.isBlank(value)) {
            return CLASSIFICATION_UNKNOWN;
        }

        String token = value.trim().replaceAll('[^A-Za-z0-9_.-]', '');
        return String.isBlank(token) ? CLASSIFICATION_UNKNOWN : token.left(80);
    }

    private static Boolean isNamedCredentialMissingMessage(String message) {
        return message.contains('named credential') &&
            (message.contains('not exist') ||
            message.contains('does not exist') ||
            message.contains('not found') ||
            message.contains('not configured') ||
            message.contains('not visible'));
    }

    private static Boolean isCalloutDisabledMessage(String message) {
        return message.contains('callout blocked') &&
            message.contains('enabled for callouts');
    }

    private static Boolean isUnauthorisedMessage(String message) {
        return message.contains('401') ||
            message.contains('unauthorized') ||
            message.contains('unauthorised') ||
            message.contains('invalid_session_id') ||
            message.contains('principalunauthenticated') ||
            message.contains('invalid_grant') ||
            message.contains('unable to fetch the oauth token') ||
            message.contains('authentication required') ||
            message.contains('authentication is required') ||
            message.contains('authentication failure') ||
            message.contains('missing principal authentication') ||
            (message.contains('principal') &&
            (message.contains('not authenticated') ||
            message.contains('isn\'t authenticated')));
    }

    private static Boolean isForbiddenMessage(String message) {
        return message.contains('403') ||
            message.contains('forbidden') ||
            message.contains('insufficient access') ||
            message.contains('insufficient_access');
    }

    private static Boolean isRetryableHttpStatus(Integer statusCode) {
        return statusCode != null &&
            (statusCode == 408 ||
            statusCode == 429 ||
            statusCode >= 500);
    }

    private static Boolean isRetryableConnectionMessage(String message) {
        return message.contains('timeout') ||
            message.contains('timed out') ||
            message.contains('dns') ||
            message.contains('name resolution') ||
            message.contains('resolve host') ||
            message.contains('connection reset') ||
            message.contains('connection refused') ||
            message.contains('temporarily unavailable') ||
            message.contains('service unavailable') ||
            message.contains('remote host') ||
            message.contains('unreachable');
    }

    private static Boolean isExpectedToolingQueryPayload(
        Map<String, Object> payload
    ) {
        if (
            payload == null ||
            !(payload.get('records') instanceof List<Object>) ||
            !(payload.get('done') instanceof Boolean) ||
            payload.get('totalSize') == null
        ) {
            return false;
        }

        try {
            return Integer.valueOf(String.valueOf(payload.get('totalSize'))) >=
                0;
        } catch (Exception invalidTotalSizeException) {
            return false;
        }
    }

    private static String encodeToolingQuery(String queryText) {
        return EncodingUtil.urlEncode(queryText, 'UTF-8').replace('+', '%20');
    }

    private static String sanitiseText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String output = value.trim();
        output = output.replaceAll(
            '(?i)authorization\\s*[:=]\\s*bearer\\s+[^\\s,;]+',
            '[REDACTED AUTHORIZATION HEADER]'
        );
        output = output.replaceAll(
            '(?i)auth[_-]?header\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED AUTH HEADER]'
        );
        output = output.replaceAll(
            '(?i)access[_-]?token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED TOKEN]'
        );
        output = output.replaceAll(
            '(?i)refresh[_-]?token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED REFRESH CREDENTIAL]'
        );
        output = output.replaceAll(
            '(?i)session[_-]?id\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED SESSION IDENTIFIER]'
        );
        output = output.replaceAll(
            '(?i)client[_-]?secret\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED SECRET]'
        );
        output = output.replaceAll(
            '(?i)certificate[_-]?body\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED CERTIFICATE BODY]'
        );
        output = output.replaceAll(
            '(?i)private[_-]?key\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED PRIVATE KEY]'
        );
        output = output.replaceAll(
            '(?i)password\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED PASSWORD]'
        );
        output = output.replaceAll(
            '(?i)secret\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED SECRET]'
        );
        output = output.replaceAll(
            '00D[A-Za-z0-9]{12,15}![A-Za-z0-9._-]+',
            '[REDACTED_SESSION_ID]'
        );
        output = output.replaceAll(
            '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b',
            '[REDACTED IP]'
        );
        return SecurityIpAddressSanitizer.redact(output).left(30000);
    }

    private static String normalise(String value) {
        return String.isBlank(value)
            ? ''
            : value.trim().toLowerCase().replaceAll('\\s+', ' ');
    }

    private class EndpointPreparationException extends Exception {
    }
}
