@IsTest
private class SecurityToolingPreflightServiceTest {
    private static final String MANAGED_SELF_CALLOUT_PREFIX = 'callout:fortmilo__Security_Observatory_Self';
    private static final String SOURCE_SELF_CALLOUT_PREFIX = 'callout:Security_Observatory_Self';
    private static final String TOOLING_QUERY_REQUEST_PATH = '/services/data/v66.0/tooling/query/?q=';
    private static final String SAFE_TOOLING_QUERY_BODY = '{"size":1,"totalSize":1,"done":true,"records":[{"Id":"000000000000000AAA"}]}';
    private static List<String> recordedEndpoints = new List<String>();

    @IsTest
    static void checkSelfCalloutAccessReturnsAvailableForSafeToolingResponse() {
        Test.setMock(
            HttpCalloutMock.class,
            new PreflightMock(
                200,
                '{"size":1,"totalSize":1,"done":true,"records":[{"Id":"000000000000000AAA"}]}'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(true, result.available);
        System.assertEquals(false, result.unavailable);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
            result.classification
        );
        System.assertEquals('Ready', result.errorCategory);
        System.assertEquals(200, result.httpStatusCode);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesUnauthorised() {
        Test.setMock(
            HttpCalloutMock.class,
            new PreflightMock(
                401,
                '[{"message":"authentication required","errorCode":"INVALID_SESSION_ID"}]'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult unauthorisedResult = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, unauthorisedResult.available);
        System.assertEquals(true, unauthorisedResult.unavailable);
        System.assertEquals(true, unauthorisedResult.unauthorised);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
            unauthorisedResult.classification
        );
        System.assertEquals(
            'AuthorisationMissing',
            unauthorisedResult.errorCategory
        );
        System.assertEquals(401, unauthorisedResult.httpStatusCode);
        assertNoRawSensitiveValues(unauthorisedResult.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesForbidden() {
        Test.setMock(
            HttpCalloutMock.class,
            new PreflightMock(
                403,
                '[{"message":"insufficient access","errorCode":"INSUFFICIENT_ACCESS"}]'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult forbiddenResult = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, forbiddenResult.available);
        System.assertEquals(true, forbiddenResult.unauthorised);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS,
            forbiddenResult.classification
        );
        System.assertEquals(
            'InsufficientAccess',
            forbiddenResult.errorCategory
        );
        System.assertEquals(403, forbiddenResult.httpStatusCode);
        assertNoRawSensitiveValues(forbiddenResult.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesCalloutFailureWithoutRawBody() {
        Test.setMock(
            HttpCalloutMock.class,
            new PreflightMock(
                500,
                '[{"message":"server unavailable","errorCode":"SERVER_ERROR"}]'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(true, result.unavailable);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
            result.classification
        );
        System.assertEquals('ConnectionUnavailable', result.errorCategory);
        System.assertEquals(500, result.httpStatusCode);
        System.assert(
            result.safeMessage.contains('HTTP 500'),
            'Safe message should preserve the useful HTTP status class.'
        );
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessTreatsMalformedPayloadAsUnavailable() {
        Test.setMock(
            HttpCalloutMock.class,
            new PreflightMock(200, '[{"message":"raw Tooling API response"}]')
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
            result.classification
        );
        System.assertEquals('UnexpectedResponse', result.errorCategory);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessTreatsInvalidJsonAsUnavailable() {
        Test.setMock(HttpCalloutMock.class, new PreflightMock(200, 'not json'));

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
            result.classification
        );
        System.assertEquals('UnexpectedResponse', result.errorCategory);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessRequiresExpectedToolingEnvelope() {
        Test.setMock(HttpCalloutMock.class, new PreflightMock(200, '{}'));

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
            result.classification
        );
        System.assertEquals('UnexpectedResponse', result.errorCategory);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesThrownNamedCredentialMissing() {
        Test.setMock(
            HttpCalloutMock.class,
            new ThrowingPreflightMock(
                'Named Credential Security_Observatory_Self does not exist.'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(true, result.setupMissing);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING,
            result.classification
        );
        System.assertEquals('SetupMissing', result.errorCategory);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesThrownUnauthorised() {
        Test.setMock(
            HttpCalloutMock.class,
            new ThrowingPreflightMock('HTTP 401 unauthorized.')
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(true, result.unauthorised);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
            result.classification
        );
        System.assertEquals('AuthorisationMissing', result.errorCategory);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesNamedCredentialAuthenticationExceptions() {
        List<String> authenticationMessages = new List<String>{
            'Unable to fetch the OAuth token because authentication is required.',
            'Named Credential authentication required for the External Credential principal.',
            'The External Credential principal is not authenticated.',
            'OAuth invalid_grant authentication failure.'
        };

        for (String authenticationMessage : authenticationMessages) {
            Test.setMock(
                HttpCalloutMock.class,
                new ThrowingPreflightMock(authenticationMessage)
            );

            SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();

            System.assertEquals(false, result.available);
            System.assertEquals(true, result.unauthorised);
            System.assertEquals(
                SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
                result.classification
            );
            System.assertEquals('AuthorisationMissing', result.errorCategory);
            assertNoRawSensitiveValues(result.safeMessage);
        }
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesThrownForbidden() {
        Test.setMock(
            HttpCalloutMock.class,
            new ThrowingPreflightMock('HTTP 403 forbidden.')
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(true, result.unauthorised);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS,
            result.classification
        );
        System.assertEquals('InsufficientAccess', result.errorCategory);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesRetryableTransportFailure() {
        Test.setMock(
            HttpCalloutMock.class,
            new ThrowingPreflightMock(
                'Read timed out while connecting to the remote host.'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
            result.classification
        );
        System.assertEquals('ConnectionUnavailable', result.errorCategory);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void ambiguousExternalCredentialExceptionRemainsBoundedUnknown() {
        Test.setMock(
            HttpCalloutMock.class,
            new ThrowingPreflightMock(
                'The External Credential is unavailable for this request.'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(false, result.unauthorised);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
            result.classification
        );
        System.assertEquals('CalloutFailure', result.errorCategory);
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void checkSelfCalloutAccessClassifiesDisabledCalloutMessageVariants() {
        Test.setMock(
            HttpCalloutMock.class,
            new ThrowingPreflightMock(
                'Callout blocked for named credential Security_Observatory_Self. Select quoted "Enabled for Callouts" before retrying.'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(false, result.available);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_CALLOUT_DISABLED,
            result.classification
        );
        System.assert(result.safeMessage.contains('Enable callouts'));
        assertNoRawSensitiveValues(result.safeMessage);

        Test.setMock(
            HttpCalloutMock.class,
            new ThrowingPreflightMock(
                '  CALLOUT   BLOCKED while routing the credential.\n\tThe EnAbLeD FoR CaLlOuTs setting requires review.  '
            )
        );
        SecurityToolingPreflightService.PreflightResult whitespaceVariant = SecurityToolingPreflightService.checkSelfCalloutAccess();
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_CALLOUT_DISABLED,
            whitespaceVariant.classification
        );
        assertNoRawSensitiveValues(whitespaceVariant.safeMessage);
    }

    @IsTest
    static void unrelatedCalloutErrorIsNotClassifiedAsDisabled() {
        Test.setMock(
            HttpCalloutMock.class,
            new ThrowingPreflightMock(
                'Callout transport timed out while Enabled for Callouts was already selected.'
            )
        );

        Test.startTest();
        SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
            result.classification
        );
        System.assertNotEquals(
            SecurityToolingPreflightService.CLASSIFICATION_CALLOUT_DISABLED,
            result.classification
        );
        assertNoRawSensitiveValues(result.safeMessage);
    }

    @IsTest
    static void passiveReadinessUsesOnlyFixedFailClosedStates() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        Boolean originalConnectionAttention = SecurityToolingPreflightService.connectionAttentionOverride;

        try {
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.connectionAttentionOverride = false;

            assertPassiveState(
                buildMetadata(false, false, false),
                SecurityToolingPreflightService.SETUP_STATE_SETUP_REQUIRED
            );
            assertPassiveState(
                buildMetadata(true, true, false),
                SecurityToolingPreflightService.SETUP_STATE_INSTALLED
            );
            SecurityToolingPreflightService.SetupMetadataSnapshot wrongEndpoint = buildMetadata(
                true,
                true,
                false
            );
            wrongEndpoint.endpointUsesPackagedPlaceholder = false;
            assertPassiveState(
                wrongEndpoint,
                SecurityToolingPreflightService.SETUP_STATE_SETUP_REQUIRED
            );
            SecurityToolingPreflightService.SetupReadinessResult smokeRequired = assertPassiveState(
                buildMetadata(true, true, true),
                SecurityToolingPreflightService.SETUP_STATE_CALLOUT_ENABLE_REQUIRED
            );
            System.assertEquals(false, smokeRequired.runScanAvailable);
            System.assertEquals(
                'Included with Security Observatory Admin',
                smokeRequired.principalAccessStatus,
                'An exact Admin persona must carry principal access without a second assignment or action.'
            );
            System.assertEquals(
                'Not currently checked',
                smokeRequired.calloutEnableStatus
            );
            System.assertEquals(
                'Not currently checked',
                smokeRequired.oauthAuthenticationStatus
            );

            SecurityToolingPreflightService.hasEverReachedReadyOverride = true;
            SecurityToolingPreflightService.SetupReadinessResult ready = assertPassiveState(
                buildMetadata(true, true, true),
                SecurityToolingPreflightService.SETUP_STATE_READY
            );
            System.assertEquals(true, ready.runScanAvailable);
            System.assertEquals(
                'Not currently checked',
                ready.calloutEnableStatus
            );
            System.assertEquals(
                'Not currently checked',
                ready.oauthAuthenticationStatus
            );
            System.assertEquals(
                'Previously verified',
                ready.toolingConnectionStatus
            );

            SecurityToolingPreflightService.connectionAttentionOverride = true;
            SecurityToolingPreflightService.SetupReadinessResult attention = assertPassiveState(
                buildMetadata(true, true, true),
                SecurityToolingPreflightService.SETUP_STATE_CONNECTION_ATTENTION
            );
            System.assertEquals(true, attention.runScanAvailable);
            System.assertEquals(
                'Needs attention',
                attention.toolingConnectionStatus
            );

            String serialised = JSON.serialize(attention);
            System.assert(!serialised.contains('https://'));
            System.assert(!serialised.contains('00D'));
            System.assert(!serialised.toLowerCase().contains('bearer'));
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.connectionAttentionOverride = originalConnectionAttention;
        }
    }

    @IsTest
    static void verifyReadinessClassifiesDisabledUnauthorisedForbiddenAndSuccess() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

        try {
            SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                buildMetadata(true, true, true)
            );
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.persistReadyMarkerOverride = true;

            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                false,
                SecurityToolingPreflightService.CLASSIFICATION_CALLOUT_DISABLED,
                null,
                false
            );
            SecurityToolingPreflightService.SetupReadinessResult disabled = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );
            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_CALLOUT_ENABLE_REQUIRED,
                disabled.state
            );
            System.assertEquals('Unknown', disabled.calloutEnableStatus);
            System.assertEquals(
                SecurityToolingPreflightService.CALLOUT_ENABLE_REQUIRED_MESSAGE,
                disabled.message
            );
            System.assertEquals(true, disabled.verificationAttempted);
            System.assertEquals(false, disabled.verificationRetryAvailable);
            System.assertEquals(
                'Included with Security Observatory Admin',
                disabled.principalAccessStatus
            );

            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                false,
                SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
                401,
                true
            );
            SecurityToolingPreflightService.SetupReadinessResult unauthorised = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );
            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_AUTHENTICATION_REQUIRED,
                unauthorised.state
            );
            System.assertEquals(
                SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
                unauthorised.toolingClassification
            );
            System.assertEquals('Unknown', unauthorised.calloutEnableStatus);
            System.assertEquals(
                'Included with Security Observatory Admin',
                unauthorised.principalAccessStatus
            );
            System.assertEquals(
                'Unknown',
                unauthorised.oauthAuthenticationStatus
            );
            System.assertEquals(
                SecurityToolingPreflightService.AUTHENTICATION_REQUIRED_MESSAGE,
                unauthorised.message
            );
            System.assertEquals(true, unauthorised.verificationAttempted);
            System.assertEquals(false, unauthorised.verificationRetryAvailable);

            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                false,
                SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS,
                403,
                false
            );
            SecurityToolingPreflightService.SetupReadinessResult forbidden = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );
            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                forbidden.state
            );
            System.assertEquals(
                'Included with Security Observatory Admin',
                forbidden.principalAccessStatus,
                'A Tooling 403 must not be recast as a separate principal-access assignment task.'
            );
            System.assertEquals(
                'Unknown',
                forbidden.oauthAuthenticationStatus,
                'A Tooling 403 must not fabricate Named Principal configuration evidence.'
            );
            System.assertEquals(
                'Needs attention',
                forbidden.toolingConnectionStatus
            );
            System.assertEquals(
                SecurityToolingPreflightService.PERMISSION_ATTENTION_MESSAGE,
                forbidden.message
            );
            System.assertEquals(true, forbidden.verificationAttempted);
            System.assertEquals(false, forbidden.verificationRetryAvailable);
            System.assertNotEquals(
                SecurityToolingPreflightService.AUTHENTICATION_REQUIRED_MESSAGE,
                forbidden.message
            );

            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                true,
                SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                200,
                false
            );
            SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                buildMetadata(true, true, true)
            );
            SecurityToolingPreflightService.SetupReadinessResult ready = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );
            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_READY,
                ready.state
            );
            System.assertEquals(true, ready.hasEverReachedReady);
            System.assertEquals(true, ready.runScanAvailable);
            System.assertEquals(
                SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                ready.toolingClassification
            );
            System.assertEquals('Unknown', ready.calloutEnableStatus);
            System.assertEquals(
                'Included with Security Observatory Admin',
                ready.principalAccessStatus
            );
            System.assertEquals('Unknown', ready.oauthAuthenticationStatus);
            System.assertEquals('Verified', ready.toolingConnectionStatus);
            System.assertEquals('Configured', ready.endpointStatus);
            System.assertEquals(true, ready.verificationAttempted);
            System.assertEquals(false, ready.verificationRetryAvailable);
            assertSafeReadinessResult(ready);
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
        }
    }

    @IsTest
    static void successfulToolingAgainstKnownWrongOrgDoesNotReachReady() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'prewrong'
        );

        System.runAs(adminUser) {
            SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
            Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
            Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
            SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

            try {
                Security_Scan__c scan = createScanWithoutRetention();
                SecurityToolingPreflightService.SetupMetadataSnapshot wrongEndpoint = buildMetadata(
                    true,
                    true,
                    false
                );
                wrongEndpoint.endpointUsesPackagedPlaceholder = false;
                SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                    wrongEndpoint
                );
                SecurityToolingPreflightService.hasEverReachedReadyOverride = null;
                SecurityToolingPreflightService.persistReadyMarkerOverride = null;
                SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                    true,
                    SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                    200,
                    false
                );

                Test.startTest();
                SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                    true,
                    true
                );
                Test.stopTest();

                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_SETUP_REQUIRED,
                    result.state
                );
                System.assertEquals(false, result.hasEverReachedReady);
                System.assertEquals(false, result.runScanAvailable);
                System.assertEquals('Problem', result.endpointStatus);
                System.assertEquals(
                    'Setup attention required',
                    result.toolingConnectionStatus
                );
                System.assertEquals(
                    SecurityToolingPreflightService.WRONG_ORG_ENDPOINT_MESSAGE,
                    result.message
                );
                Security_Source_Org__c sourceOrg = [
                    SELECT Tooling_Connection_Verified_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :scan.Source_Org__c
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    null,
                    sourceOrg.Tooling_Connection_Verified_At__c,
                    'A successful request to a definitively different org must not stamp local READY.'
                );
                assertSafeReadinessResult(result);
            } finally {
                SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
                SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
                SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
                SecurityToolingPreflightService.testPreflightResult = originalPreflight;
            }
        }
    }

    @IsTest
    static void successfulToolingWithUnknownEndpointMayReachReady() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

        try {
            SecurityToolingPreflightService.SetupMetadataSnapshot unknownEndpoint = buildMetadata(
                true,
                true,
                null
            );
            System.assertEquals(
                null,
                unknownEndpoint.endpointMatchesCurrentOrg
            );
            SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                unknownEndpoint
            );
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.persistReadyMarkerOverride = true;
            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                true,
                SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                200,
                false
            );

            SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );

            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_READY,
                result.state
            );
            System.assertEquals(true, result.hasEverReachedReady);
            System.assertEquals(true, result.runScanAvailable);
            System.assertEquals('Not inspected', result.endpointStatus);
            System.assertEquals('Verified', result.toolingConnectionStatus);
            assertSafeReadinessResult(result);
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
        }
    }

    @IsTest
    static void metadataInspectionFailureDoesNotBlockLiveToolingVerification() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

        try {
            SecurityToolingPreflightService.setupMetadataGateway = new ThrowingMetadataGateway();
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.persistReadyMarkerOverride = true;
            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                true,
                SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                200,
                false
            );
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount = 0;

            SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );

            System.assertEquals(
                1,
                SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount,
                'Advisory metadata inspection failure must not suppress the live Tooling callout.'
            );
            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_READY,
                result.state
            );
            System.assertEquals(
                'Not inspected',
                result.packageComponentsStatus
            );
            System.assertEquals('Not inspected', result.endpointStatus);
            System.assertEquals('Unknown', result.calloutEnableStatus);
            System.assertEquals('Unknown', result.oauthAuthenticationStatus);
            System.assertEquals('Verified', result.toolingConnectionStatus);
            assertSafeReadinessResult(result);
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
        }
    }

    @IsTest
    static void successfulToolingWithFailedReadinessSaveRemainsFailClosedAccurately() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

        try {
            SecurityToolingPreflightService.setupMetadataGateway = new ThrowingMetadataGateway();
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.persistReadyMarkerOverride = false;
            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                true,
                SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                200,
                false
            );
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount = 0;

            SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );

            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                result.state
            );
            System.assertEquals(false, result.hasEverReachedReady);
            System.assertEquals(false, result.runScanAvailable);
            System.assertEquals(
                SecurityToolingPreflightService.READINESS_STATE_SAVE_FAILED_MESSAGE,
                result.message
            );
            System.assertEquals('Unknown', result.calloutEnableStatus);
            System.assertEquals('Unknown', result.oauthAuthenticationStatus);
            System.assertEquals('Verified', result.toolingConnectionStatus);
            System.assertEquals(
                1,
                SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount
            );
            assertSafeReadinessResult(result);
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
        }
    }

    @IsTest
    static void successfulToolingWithFailedStateSavePreservesHistoricalReady() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'presave'
        );

        System.runAs(adminUser) {
            SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
            Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
            Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
            SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

            try {
                Security_Scan__c scan = createScanWithoutRetention();
                Datetime originalVerifiedAt = System.now().addDays(-2);
                Datetime originalAttentionAt = System.now().addDays(-1);
                Database.update(
                    new Security_Source_Org__c(
                        Id = scan.Source_Org__c,
                        Tooling_Connection_Verified_At__c = originalVerifiedAt,
                        Tooling_Connection_Attention_At__c = originalAttentionAt
                    ),
                    AccessLevel.USER_MODE
                );
                Security_Source_Org__c originalState = [
                    SELECT
                        Tooling_Connection_Verified_At__c,
                        Tooling_Connection_Attention_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :scan.Source_Org__c
                    WITH USER_MODE
                    LIMIT 1
                ];

                SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                    buildMetadata(true, true, true)
                );
                SecurityToolingPreflightService.hasEverReachedReadyOverride = null;
                SecurityToolingPreflightService.persistReadyMarkerOverride = false;
                SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                    true,
                    SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                    200,
                    false
                );

                Test.startTest();
                SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                    true,
                    true
                );
                Test.stopTest();

                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_CONNECTION_ATTENTION,
                    result.state
                );
                System.assertEquals(true, result.hasEverReachedReady);
                System.assertEquals(true, result.runScanAvailable);
                System.assertEquals(
                    SecurityToolingPreflightService.READINESS_STATE_SAVE_FAILED_MESSAGE,
                    result.message
                );
                System.assertEquals('Verified', result.toolingConnectionStatus);

                Security_Source_Org__c unchangedState = [
                    SELECT
                        Tooling_Connection_Verified_At__c,
                        Tooling_Connection_Attention_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :scan.Source_Org__c
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    originalState.Tooling_Connection_Verified_At__c,
                    unchangedState.Tooling_Connection_Verified_At__c,
                    'A current-state save failure must preserve the historical READY marker.'
                );
                System.assertEquals(
                    originalState.Tooling_Connection_Attention_At__c,
                    unchangedState.Tooling_Connection_Attention_At__c,
                    'The DTO must not imply that connection attention was cleared when persistence failed.'
                );
                assertSafeReadinessResult(result);
            } finally {
                SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
                SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
                SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
                SecurityToolingPreflightService.testPreflightResult = originalPreflight;
            }
        }
    }

    @IsTest
    static void completedUnknownVerificationIsBoundedAndNonCircular() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

        try {
            SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                buildMetadata(true, true, true)
            );
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                false,
                SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
                null,
                false
            );

            SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );

            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                result.state
            );
            System.assertEquals('Unknown', result.calloutEnableStatus);
            System.assertEquals('Unknown', result.oauthAuthenticationStatus);
            System.assertEquals(
                'Needs attention',
                result.toolingConnectionStatus
            );
            System.assertEquals(
                SecurityToolingPreflightService.CONNECTION_CHECK_FAILED_MESSAGE,
                result.message
            );
            System.assertEquals(true, result.verificationAttempted);
            System.assertEquals(false, result.verificationRetryAvailable);
            System.assertNotEquals(
                'Verify the Tooling connection before running the first scan.',
                result.message
            );
            System.assertNotEquals(
                'Action required',
                result.calloutEnableStatus,
                'A timeout or transport failure must not fabricate disabled-callout evidence.'
            );
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
        }
    }

    @IsTest
    static void completedTransportFailureAllowsOnlyBoundedRetry() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

        try {
            SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                buildMetadata(true, true, true)
            );
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                false,
                SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
                null,
                false,
                'ConnectionUnavailable'
            );

            SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );

            System.assertEquals(
                SecurityToolingPreflightService.SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                result.state
            );
            System.assertEquals('Unknown', result.calloutEnableStatus);
            System.assertEquals('Unknown', result.oauthAuthenticationStatus);
            System.assertEquals(
                'Connection unavailable',
                result.toolingConnectionStatus
            );
            System.assertEquals(
                SecurityToolingPreflightService.CONNECTION_UNAVAILABLE_MESSAGE,
                result.message
            );
            System.assertEquals(true, result.verificationAttempted);
            System.assertEquals(true, result.verificationRetryAvailable);
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
        }
    }

    @IsTest
    static void completedVerificationNeverReturnsPassiveVerifyAgainMessage() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

        try {
            SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                buildMetadata(true, true, true)
            );
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            List<SecurityToolingPreflightService.PreflightResult> completedFailures = new List<SecurityToolingPreflightService.PreflightResult>{
                buildPreflight(
                    false,
                    SecurityToolingPreflightService.CLASSIFICATION_CALLOUT_DISABLED,
                    null,
                    false
                ),
                buildPreflight(
                    false,
                    SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
                    401,
                    true
                ),
                buildPreflight(
                    false,
                    SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS,
                    403,
                    true
                ),
                buildPreflight(
                    false,
                    SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING,
                    null,
                    false
                ),
                buildPreflight(
                    false,
                    SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
                    null,
                    false
                ),
                buildPreflight(
                    false,
                    SecurityToolingPreflightService.CLASSIFICATION_UNKNOWN,
                    null,
                    false
                )
            };

            for (
                SecurityToolingPreflightService.PreflightResult completedFailure : completedFailures
            ) {
                SecurityToolingPreflightService.testPreflightResult = completedFailure;
                SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                    true,
                    true
                );

                System.assertEquals(true, result.verificationAttempted);
                System.assertEquals(false, result.runScanAvailable);
                System.assertNotEquals(
                    'Verify the Tooling connection before running the first scan.',
                    result.message,
                    'A completed verification must never return the passive Verify-again instruction.'
                );
            }
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
        }
    }

    @IsTest
    static void successfulVerifyCreatesFreshStickyMarkerInUserMode() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'prefresh'
        );

        System.runAs(adminUser) {
            SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
            Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
            Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
            SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

            try {
                SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                    buildMetadata(true, true, true)
                );
                SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
                SecurityToolingPreflightService.persistReadyMarkerOverride = null;
                SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                    true,
                    SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                    200,
                    false
                );

                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Source_Org__c
                        WHERE Org_Id__c = :UserInfo.getOrganizationId()
                        WITH USER_MODE
                    ]
                );

                Test.startTest();
                SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                    true,
                    true
                );
                Test.stopTest();

                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_READY,
                    result.state
                );
                List<Security_Source_Org__c> sourceOrgs = [
                    SELECT
                        Org_Id__c,
                        Is_Local__c,
                        Is_Active__c,
                        Raw_Organization_Type__c,
                        Tooling_Connection_Verified_At__c
                    FROM Security_Source_Org__c
                    WHERE Org_Id__c = :UserInfo.getOrganizationId()
                    WITH USER_MODE
                    LIMIT 2
                ];
                System.assertEquals(1, sourceOrgs.size());
                System.assertEquals(true, sourceOrgs[0].Is_Local__c);
                System.assertEquals(true, sourceOrgs[0].Is_Active__c);
                System.assertEquals(
                    null,
                    sourceOrgs[0].Raw_Organization_Type__c,
                    'First-run user-mode creation must not widen or write the read-only raw organization type.'
                );
                System.assertNotEquals(
                    null,
                    sourceOrgs[0].Tooling_Connection_Verified_At__c
                );
            } finally {
                SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
                SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
                SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
                SecurityToolingPreflightService.testPreflightResult = originalPreflight;
            }
        }
    }

    @IsTest
    static void testPreflightResultIsSanitisedAndCopied() {
        SecurityToolingPreflightService.PreflightResult injectedResult = new SecurityToolingPreflightService.PreflightResult();
        injectedResult.available = false;
        injectedResult.unavailable = true;
        injectedResult.setupMissing = true;
        injectedResult.unauthorised = false;
        injectedResult.classification = SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
        injectedResult.errorCategory = 'SetupMissing';
        injectedResult.safeMessage = ('Setup visibility detail included raw IP ' +
        SecurityIpTestInputs.IPV4 +
        ' and ' +
        SecurityIpTestInputs.IPV6 +
        '.');
        injectedResult.namedCredentialDeveloperName = 'Security_Observatory_Self';

        SecurityToolingPreflightService.testPreflightResult = injectedResult;

        try {
            Test.startTest();
            SecurityToolingPreflightService.PreflightResult result = SecurityToolingPreflightService.checkSelfCalloutAccess();
            Test.stopTest();

            System.assertEquals(false, result.available);
            System.assertEquals(true, result.setupMissing);
            System.assertEquals(
                SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING,
                result.classification
            );
            assertNoRawSensitiveValues(result.safeMessage);
            System.assertEquals(
                'Security_Observatory_Self',
                result.namedCredentialDeveloperName
            );
        } finally {
            SecurityToolingPreflightService.testPreflightResult = null;
        }
    }

    @IsTest
    static void copyResultHandlesNullAndSanitisesDefensiveFields() {
        SecurityToolingPreflightService.PreflightResult nullCopy = SecurityToolingPreflightService.copyResult(
            null
        );

        System.assertEquals(false, nullCopy.available);
        System.assertEquals(true, nullCopy.unavailable);
        System.assertEquals(
            SecurityToolingPreflightService.CLASSIFICATION_UNKNOWN,
            nullCopy.classification
        );
        System.assertEquals('Unknown', nullCopy.errorCategory);
        System.assertEquals(
            'Security_Observatory_Self',
            nullCopy.namedCredentialDeveloperName
        );

        SecurityToolingPreflightService.PreflightResult source = new SecurityToolingPreflightService.PreflightResult();
        source.available = false;
        source.unavailable = true;
        source.setupMissing = false;
        source.unauthorised = true;
        source.classification = SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS;
        source.errorCategory = 'InsufficientAccess';
        source.httpStatusCode = 403;
        source.namedCredentialDeveloperName = '   ';
        String keySeparator = '_';
        String valueSeparator = '=';
        String sessionDelimiter = '!';
        source.safeMessage =
            'authorization: ' +
            'Bearer' +
            ' abc123 ' +
            'access' +
            keySeparator +
            'token' +
            valueSeparator +
            'token-value refresh' +
            keySeparator +
            'token' +
            valueSeparator +
            'refresh-value session' +
            keySeparator +
            'id' +
            valueSeparator +
            '00D000000000' +
            '000' +
            sessionDelimiter +
            'SESSIONVALUE client' +
            keySeparator +
            'secret' +
            valueSeparator +
            'super-secret-value password' +
            valueSeparator +
            'raw-password certificate' +
            keySeparator +
            'body' +
            valueSeparator +
            'raw-certificate-body private' +
            keySeparator +
            'key' +
            valueSeparator +
            ('raw-private-key ip=' +
            SecurityIpTestInputs.IPV4 +
            ' ipv6=' +
            SecurityIpTestInputs.IPV6);

        SecurityToolingPreflightService.PreflightResult copied = SecurityToolingPreflightService.copyResult(
            source
        );

        System.assertNotEquals(source, copied, 'Copy must be independent.');
        System.assertEquals(false, copied.available);
        System.assertEquals(true, copied.unavailable);
        System.assertEquals(true, copied.unauthorised);
        System.assertEquals(403, copied.httpStatusCode);
        System.assertEquals(
            'Security_Observatory_Self',
            copied.namedCredentialDeveloperName,
            'Blank injected names must fall back to the approved Named Credential.'
        );
        assertNoRawSensitiveValues(copied.safeMessage);
        System.assert(copied.safeMessage.contains('[REDACTED'));
    }

    @IsTest
    static void persistSetupStatusDetailCreatesThenUpdatesSanitisedEvidence() {
        SecurityToolingPreflightService.PreflightResult available = new SecurityToolingPreflightService.PreflightResult();
        available.available = true;
        available.unavailable = false;
        available.setupMissing = false;
        available.unauthorised = false;
        available.classification = null;
        available.errorCategory = 'Ready';
        available.safeMessage = 'Available.';

        SecurityToolingPreflightService.persistSetupStatusDetail(
            null,
            available
        );

        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'prepersist'
        );

        System.runAs(adminUser) {
            SecurityToolingPreflightService.hasEverReachedReadyOverride = null;
            SecurityToolingPreflightService.persistReadyMarkerOverride = null;
            Security_Scan__c scan = createScanWithoutRetention();
            SecurityToolingPreflightService.persistSetupStatusDetail(
                scan.Id,
                null
            );

            Test.startTest();
            SecurityToolingPreflightService.persistSetupStatusDetail(
                scan.Id,
                available
            );

            List<Security_Scan_Detail__c> insertedRows = [
                SELECT
                    Id,
                    ApiType__c,
                    DetailKey__c,
                    Evidence__c,
                    Evidence_Type__c,
                    MetricKey__c,
                    Platform__c,
                    Recommendation__c,
                    RetainUntil__c,
                    SensitiveDataRedacted__c,
                    SourceObjectApiName__c,
                    SourceRecordName__c,
                    Source_Org__c,
                    Status__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
            ];
            System.assertEquals(1, insertedRows.size());
            Security_Scan_Detail__c inserted = insertedRows[0];
            System.assertEquals('Available', inserted.Status__c);
            System.assertEquals('Unknown', inserted.ApiType__c);
            System.assertEquals('source_available', inserted.Platform__c);
            System.assertEquals('Inferred', inserted.Evidence_Type__c);
            System.assertEquals(
                'tooling_api.self_callout.status',
                inserted.MetricKey__c
            );
            System.assertEquals(
                'NamedCredential',
                inserted.SourceObjectApiName__c
            );
            System.assertEquals(
                'Security_Observatory_Self',
                inserted.SourceRecordName__c
            );
            System.assertEquals(scan.Source_Org__c, inserted.Source_Org__c);
            System.assertEquals(true, inserted.SensitiveDataRedacted__c);
            System.assertEquals(
                Date.today().addDays(365),
                inserted.RetainUntil__c
            );
            System.assert(
                inserted.Evidence__c.contains('Classification=Unknown.')
            );
            System.assert(inserted.Evidence__c.contains('Status=Available.'));
            assertNoRawSensitiveValues(inserted.Evidence__c);
            System.assertEquals(
                false,
                inserted.Evidence__c.contains(String.valueOf(scan.Id)),
                'Persisted setup evidence must not include the scan record id.'
            );
            System.assert(inserted.Recommendation__c.contains('advisory'));

            SecurityToolingPreflightService.PreflightResult unavailable = new SecurityToolingPreflightService.PreflightResult();
            unavailable.available = false;
            unavailable.unavailable = true;
            unavailable.setupMissing = false;
            unavailable.unauthorised = false;
            unavailable.classification = ' Unsafe / Status ! ';
            unavailable.errorCategory = 'CalloutFailure';
            unavailable.httpStatusCode = 503;
            unavailable.safeMessage = 'Unavailable.';

            SecurityToolingPreflightService.persistSetupStatusDetail(
                scan.Id,
                unavailable
            );
            Test.stopTest();

            List<Security_Scan_Detail__c> updatedRows = [
                SELECT Id, ApiType__c, Evidence__c, Platform__c, Status__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
            ];
            System.assertEquals(
                1,
                updatedRows.size(),
                'A repeated preflight must update its stable detail row.'
            );
            System.assertEquals(inserted.Id, updatedRows[0].Id);
            System.assertEquals('Unavailable', updatedRows[0].Status__c);
            System.assertEquals('UnsafeStatus', updatedRows[0].ApiType__c);
            System.assertEquals(
                'dependency_unavailable',
                updatedRows[0].Platform__c
            );
            System.assert(
                updatedRows[0].Evidence__c.contains('HTTP status=503.')
            );
            assertNoRawSensitiveValues(updatedRows[0].Evidence__c);
            System.assertEquals(
                false,
                updatedRows[0].Evidence__c.contains(String.valueOf(scan.Id)),
                'Updated setup evidence must not include the scan record id.'
            );
            System.assertEquals(
                false,
                updatedRows[0].Evidence__c.contains('!'),
                'Persisted classification evidence must contain only the safe token.'
            );
            Security_Source_Org__c verifiedSourceOrg = [
                SELECT
                    Tooling_Connection_Verified_At__c,
                    Tooling_Connection_Attention_At__c
                FROM Security_Source_Org__c
                WHERE Id = :scan.Source_Org__c
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertNotEquals(
                null,
                verifiedSourceOrg.Tooling_Connection_Verified_At__c,
                'A successful real preflight status must retain the sticky non-secret marker.'
            );
            System.assertNotEquals(
                null,
                verifiedSourceOrg.Tooling_Connection_Attention_At__c,
                'A later failed live preflight must persist connection attention independently of retained detail rows.'
            );
        }
    }

    @IsTest
    static void durableConnectionAttentionSurvivesRefreshAndClearsOnSuccess() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'prelate'
        );

        System.runAs(adminUser) {
            SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
            Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
            Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
            SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

            try {
                Security_Scan__c scan = createScanWithoutRetention();
                Datetime originalVerifiedAt = System.now().addDays(-1);
                Database.update(
                    new Security_Source_Org__c(
                        Id = scan.Source_Org__c,
                        Tooling_Connection_Verified_At__c = originalVerifiedAt,
                        Tooling_Connection_Attention_At__c = null
                    ),
                    AccessLevel.USER_MODE
                );
                originalVerifiedAt = [
                    SELECT Tooling_Connection_Verified_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :scan.Source_Org__c
                    WITH USER_MODE
                    LIMIT 1
                ]
                .Tooling_Connection_Verified_At__c;

                SecurityToolingPreflightService.hasEverReachedReadyOverride = null;
                SecurityToolingPreflightService.persistReadyMarkerOverride = null;
                SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                    buildMetadata(true, true, true)
                );
                SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                    false,
                    SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
                    null,
                    false
                );

                Test.startTest();
                SecurityToolingPreflightService.SetupReadinessResult liveFailure = SecurityToolingPreflightService.verifySetupReadiness(
                    true,
                    true
                );
                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_CONNECTION_ATTENTION,
                    liveFailure.state
                );
                System.assertEquals(true, liveFailure.hasEverReachedReady);
                System.assertEquals(true, liveFailure.runScanAvailable);
                System.assertEquals(
                    'Needs attention',
                    liveFailure.toolingConnectionStatus
                );
                System.assertEquals(true, liveFailure.verificationAttempted);
                System.assertEquals(
                    SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
                    liveFailure.toolingClassification
                );
                System.assertEquals(
                    false,
                    liveFailure.verificationRetryAvailable
                );

                Security_Source_Org__c attentionSourceOrg = [
                    SELECT
                        Tooling_Connection_Verified_At__c,
                        Tooling_Connection_Attention_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :scan.Source_Org__c
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    originalVerifiedAt,
                    attentionSourceOrg.Tooling_Connection_Verified_At__c,
                    'A live failure must not erase or rewrite the historical READY timestamp.'
                );
                System.assertNotEquals(
                    null,
                    attentionSourceOrg.Tooling_Connection_Attention_At__c
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE Source_Org__c = :scan.Source_Org__c
                        WITH USER_MODE
                    ],
                    'Durable connection attention must not depend on retained scan detail rows.'
                );

                Integer liveFailurePreflightInvocationCount = SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount;
                Integer liveFailureMetadataInvocationCount = SecurityToolingPreflightService.setupMetadataGatewayInvocationCount;
                SecurityToolingPreflightService.SetupReadinessResult passiveAttention = SecurityToolingPreflightService.getSetupReadiness(
                    true,
                    true
                );
                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_CONNECTION_ATTENTION,
                    passiveAttention.state
                );
                System.assertEquals(
                    'Needs attention',
                    passiveAttention.toolingConnectionStatus
                );
                System.assertEquals(
                    'Not currently checked',
                    passiveAttention.calloutEnableStatus,
                    'Historical attention must not reuse callout status from the failed live response.'
                );
                System.assertEquals(
                    'Not currently checked',
                    passiveAttention.oauthAuthenticationStatus
                );
                System.assertEquals(
                    liveFailurePreflightInvocationCount,
                    SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount,
                    'Passive attention refresh must not reuse or rerun live Tooling preflight evidence.'
                );
                System.assertEquals(
                    liveFailureMetadataInvocationCount + 1,
                    SecurityToolingPreflightService.setupMetadataGatewayInvocationCount,
                    'Passive attention refresh may perform one fresh advisory metadata inspection.'
                );

                SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                    true,
                    SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
                    200,
                    false
                );
                SecurityToolingPreflightService.SetupReadinessResult liveSuccess = SecurityToolingPreflightService.verifySetupReadiness(
                    true,
                    true
                );
                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_READY,
                    liveSuccess.state
                );
                System.assertEquals(
                    'Verified',
                    liveSuccess.toolingConnectionStatus
                );
                System.assertEquals('Unknown', liveSuccess.calloutEnableStatus);
                System.assertEquals(
                    'Unknown',
                    liveSuccess.oauthAuthenticationStatus
                );

                Security_Source_Org__c clearedSourceOrg = [
                    SELECT
                        Tooling_Connection_Verified_At__c,
                        Tooling_Connection_Attention_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :scan.Source_Org__c
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    originalVerifiedAt,
                    clearedSourceOrg.Tooling_Connection_Verified_At__c
                );
                System.assertEquals(
                    null,
                    clearedSourceOrg.Tooling_Connection_Attention_At__c,
                    'A successful live verification must clear durable connection attention.'
                );

                Integer liveSuccessPreflightInvocationCount = SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount;
                Integer liveSuccessMetadataInvocationCount = SecurityToolingPreflightService.setupMetadataGatewayInvocationCount;
                SecurityToolingPreflightService.SetupReadinessResult passiveReady = SecurityToolingPreflightService.getSetupReadiness(
                    true,
                    true
                );
                Test.stopTest();

                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_READY,
                    passiveReady.state
                );
                System.assertEquals(
                    'Previously verified',
                    passiveReady.toolingConnectionStatus
                );
                System.assertEquals(
                    'Not currently checked',
                    passiveReady.calloutEnableStatus
                );
                System.assertEquals(
                    'Not currently checked',
                    passiveReady.oauthAuthenticationStatus
                );
                System.assertEquals(
                    liveSuccessPreflightInvocationCount,
                    SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount,
                    'Passive READY refresh must not reuse or rerun the prior successful Tooling preflight.'
                );
                System.assertEquals(
                    liveSuccessMetadataInvocationCount + 1,
                    SecurityToolingPreflightService.setupMetadataGatewayInvocationCount,
                    'Passive READY refresh may perform one fresh advisory metadata inspection.'
                );
                assertSafeReadinessResult(passiveReady);
            } finally {
                SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
                SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
                SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
                SecurityToolingPreflightService.testPreflightResult = originalPreflight;
            }
        }
    }

    @IsTest
    static void neverReadyFailureDoesNotCreateConnectionAttention() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'prenev'
        );

        System.runAs(adminUser) {
            SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
            Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
            Boolean originalPersistOverride = SecurityToolingPreflightService.persistReadyMarkerOverride;
            SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;

            try {
                Security_Scan__c scan = createScanWithoutRetention();
                SecurityToolingPreflightService.hasEverReachedReadyOverride = null;
                SecurityToolingPreflightService.persistReadyMarkerOverride = null;
                SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                    buildMetadata(true, true, true)
                );
                SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                    false,
                    SecurityToolingPreflightService.CLASSIFICATION_UNAVAILABLE,
                    null,
                    false
                );

                Test.startTest();
                SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
                    true,
                    true
                );
                Test.stopTest();

                System.assertEquals(
                    SecurityToolingPreflightService.SETUP_STATE_TOOLING_SMOKE_REQUIRED,
                    result.state
                );
                Security_Source_Org__c sourceOrg = [
                    SELECT
                        Tooling_Connection_Verified_At__c,
                        Tooling_Connection_Attention_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :scan.Source_Org__c
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(
                    null,
                    sourceOrg.Tooling_Connection_Verified_At__c
                );
                System.assertEquals(
                    null,
                    sourceOrg.Tooling_Connection_Attention_At__c,
                    'A never-ready failure must not create a bypass-capable state.'
                );
            } finally {
                SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
                SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
                SecurityToolingPreflightService.persistReadyMarkerOverride = originalPersistOverride;
                SecurityToolingPreflightService.testPreflightResult = originalPreflight;
            }
        }
    }

    @IsTest
    static void retainedAvailableLegacyProofBootstrapsStickyMarker() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'preleg'
        );

        System.runAs(adminUser) {
            Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
            try {
                Security_Scan__c scan = createScanWithoutRetention();
                insertRetainedToolingStatus(
                    scan,
                    'Available',
                    System.now().addMinutes(-1)
                );
                SecurityToolingPreflightService.hasEverReachedReadyOverride = null;

                Test.startTest();
                Boolean readyForScan = SecurityToolingPreflightService.hasEverReachedReadyForScanStart();
                Test.stopTest();

                System.assertEquals(true, readyForScan);
                Security_Source_Org__c sourceOrg = [
                    SELECT Tooling_Connection_Verified_At__c
                    FROM Security_Source_Org__c
                    WHERE Id = :scan.Source_Org__c
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertNotEquals(
                    null,
                    sourceOrg.Tooling_Connection_Verified_At__c
                );
            } finally {
                SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
            }
        }
    }

    @IsTest
    static void persistSetupStatusDetailFailsClosedWithoutAdminAccess() {
        User unpermittedUser = createUnpermittedUser('predeny');
        SecurityToolingPreflightService.PreflightResult unavailable = new SecurityToolingPreflightService.PreflightResult();
        unavailable.available = false;
        unavailable.unavailable = true;
        unavailable.setupMissing = true;
        unavailable.unauthorised = false;
        unavailable.classification = SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
        unavailable.errorCategory = 'SetupMissing';
        unavailable.safeMessage = 'Setup unavailable.';
        Id scanId;
        Boolean accessFailureRaised = false;
        String accessFailureType;

        System.runAs(unpermittedUser) {
            Security_Scan__c scan = createScanWithoutRetention();
            scanId = scan.Id;

            Test.startTest();
            try {
                SecurityToolingPreflightService.persistSetupStatusDetail(
                    scan.Id,
                    unavailable
                );
            } catch (Exception expectedException) {
                accessFailureRaised = true;
                accessFailureType = expectedException.getTypeName();
            }
            Test.stopTest();
        }

        System.assertEquals(
            true,
            accessFailureRaised,
            'A user without the packaged Admin permission set must fail closed.'
        );
        System.assert(
            new Set<String>{
                    'System.QueryException',
                    'System.SecurityException'
                }
                .contains(accessFailureType),
            'USER_MODE persistence must fail with an access-control exception type.'
        );
        System.assertEquals(
            0,
            [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scanId
                WITH SYSTEM_MODE
            ],
            'Failed USER_MODE persistence must not create evidence.'
        );
    }

    @IsTest
    static void endpointPreparationDerivesNormalisedSubscriberUrls() {
        String expectedBaseUrl = 'https://subscriber.example.invalid';
        String baseUrl = SecurityToolingPreflightService.normaliseEndpoint(
            expectedBaseUrl + '///'
        );

        System.assertEquals(expectedBaseUrl, baseUrl);
        System.assertEquals(
            expectedBaseUrl + '/services/oauth2/authorize',
            SecurityToolingPreflightService.buildEndpointPreparationAuthorizeUrl(
                baseUrl
            )
        );
        System.assertEquals(
            expectedBaseUrl + '/services/oauth2/token',
            SecurityToolingPreflightService.buildEndpointPreparationTokenUrl(
                baseUrl
            )
        );
    }

    @IsTest
    static void endpointPreparationPreservesEaipStructure() {
        String baseUrl = 'https://subscriber.example.invalid';
        ConnectApi.ExternalAuthIdentityProvider source = new ConnectApi.ExternalAuthIdentityProvider();
        source.fullName = 'fortmilo__Security_Observatory_Self_EAIP';
        source.label = 'Existing identity provider';
        source.description = 'Existing description';
        source.authenticationProtocol = ConnectApi.IdentityProviderAuthProtocol.OAuth;
        source.authenticationFlow = ConnectApi.IdentityProviderAuthFlow.AuthorizationCode;
        source.authorizeUrl = 'https://old-authorize.example.invalid';
        source.tokenUrl = 'https://old-token.example.invalid';
        source.userInfoUrl = 'https://userinfo.example.invalid';

        ConnectApi.ExternalAuthIdentityProviderParameter sourceParameter = new ConnectApi.ExternalAuthIdentityProviderParameter();
        sourceParameter.parameterName = 'PkceEnabled';
        sourceParameter.parameterValue = 'false';
        sourceParameter.sequenceNumber = 7;
        source.parameters = new List<ConnectApi.ExternalAuthIdentityProviderParameter>{
            sourceParameter
        };

        ConnectApi.ExternalAuthIdentityProviderInput input = SecurityToolingPreflightService.buildEndpointPreparationEaipInput(
            baseUrl,
            source
        );

        System.assertEquals(source.fullName, input.fullName);
        System.assertEquals(source.label, input.label);
        System.assertEquals(source.description, input.description);
        System.assertEquals(
            source.authenticationProtocol,
            input.authenticationProtocol
        );
        System.assertEquals(
            source.authenticationFlow,
            input.authenticationFlow
        );
        System.assertEquals(
            source.clientAuthentication,
            input.clientAuthentication
        );
        System.assertEquals(
            baseUrl + '/services/oauth2/authorize',
            input.authorizeUrl
        );
        System.assertEquals(baseUrl + '/services/oauth2/token', input.tokenUrl);
        System.assertEquals(
            source.standardExternalIdentityProvider,
            input.standardExternalIdentityProvider
        );
        System.assertEquals(source.userInfoUrl, input.userInfoUrl);
        System.assertEquals(1, input.parameters.size());
        System.assertEquals(
            sourceParameter.parameterName,
            input.parameters[0].parameterName
        );
        System.assertEquals(
            sourceParameter.parameterType,
            input.parameters[0].parameterType
        );
        System.assertEquals(
            sourceParameter.parameterValue,
            input.parameters[0].parameterValue
        );
        System.assertEquals(
            sourceParameter.sequenceNumber,
            input.parameters[0].sequenceNumber
        );
    }

    @IsTest
    static void endpointPreparationPreservesNamedCredentialStructure() {
        String baseUrl = 'https://subscriber.example.invalid';
        ConnectApi.NamedCredential source = new ConnectApi.NamedCredential();
        source.developerName = 'fortmilo__Security_Observatory_Self';
        source.masterLabel = 'Existing Named Credential';
        source.description = 'Existing description';
        source.type = ConnectApi.NamedCredentialType.SecuredEndpoint;
        source.calloutUrl = 'https://old-service.example.invalid';

        ConnectApi.NamedCredentialCalloutOptions sourceCalloutOptions = new ConnectApi.NamedCredentialCalloutOptions();
        sourceCalloutOptions.allowMergeFieldsInBody = false;
        sourceCalloutOptions.allowMergeFieldsInHeader = false;
        sourceCalloutOptions.generateAuthorizationHeader = true;
        source.calloutOptions = sourceCalloutOptions;

        ConnectApi.NamedCredentialParameter managedByNamespace = new ConnectApi.NamedCredentialParameter();
        managedByNamespace.parameterName = 'ManagedByNamespace';
        managedByNamespace.parameterValue = '[&quot;SubscriberMode&quot;]';
        ConnectApi.NamedCredentialParameter retainedStructuralParameter = new ConnectApi.NamedCredentialParameter();
        retainedStructuralParameter.parameterName = 'AllowedNamespaces';
        retainedStructuralParameter.parameterValue = '["fortmilo"]';
        source.parameters = new List<ConnectApi.NamedCredentialParameter>{
            managedByNamespace,
            retainedStructuralParameter
        };

        ConnectApi.ExternalCredential sourceExternalCredential = new ConnectApi.ExternalCredential();
        sourceExternalCredential.developerName = 'fortmilo__Security_Observatory_Self_EC';
        source.externalCredentials = new List<ConnectApi.ExternalCredential>{
            sourceExternalCredential
        };

        ConnectApi.NamedCredentialInput input = SecurityToolingPreflightService.buildEndpointPreparationNamedCredentialInput(
            baseUrl,
            source
        );

        System.assertEquals(
            'fortmilo__Security_Observatory_Self',
            input.developerName,
            'A namespace-qualified Named Credential getter value must stay qualified in the update input DTO.'
        );
        System.assertEquals(source.masterLabel, input.masterLabel);
        System.assertEquals(source.description, input.description);
        System.assertEquals(source.type, input.type);
        System.assertEquals(baseUrl, input.calloutUrl);
        System.assertEquals(
            sourceCalloutOptions.allowMergeFieldsInBody,
            input.calloutOptions.allowMergeFieldsInBody
        );
        System.assertEquals(
            sourceCalloutOptions.allowMergeFieldsInHeader,
            input.calloutOptions.allowMergeFieldsInHeader
        );
        System.assertEquals(
            sourceCalloutOptions.generateAuthorizationHeader,
            input.calloutOptions.generateAuthorizationHeader
        );
        System.assertEquals(1, input.externalCredentials.size());
        System.assertEquals(
            'fortmilo__Security_Observatory_Self_EC',
            input.externalCredentials[0].developerName,
            'A namespace-qualified External Credential getter value must stay qualified in the update input DTO; the managed subscriber update rejects the stripped name.'
        );
        System.assertEquals(2, input.parameters.size());
        System.assertEquals(
            managedByNamespace.parameterName,
            input.parameters[0].parameterName
        );
        System.assertEquals(
            managedByNamespace.parameterType,
            input.parameters[0].parameterType
        );
        System.assertEquals(
            '["SubscriberMode"]',
            input.parameters[0].parameterValue,
            'SubscriberMode must survive HTML/entity normalisation without changing control mode.'
        );
        System.assertEquals(
            retainedStructuralParameter.parameterName,
            input.parameters[1].parameterName
        );
        System.assertEquals(
            retainedStructuralParameter.parameterType,
            input.parameters[1].parameterType
        );
        System.assertEquals(
            retainedStructuralParameter.parameterValue,
            input.parameters[1].parameterValue
        );
        System.assertEquals(null, input.externalCredentials[0].parameters);
        System.assertEquals(null, input.externalCredentials[0].principals);
        Set<String> sensitiveParameterNames = new Set<String>{
            'accesstoken',
            'refreshtoken',
            'sessionid',
            'clientsecret',
            'consumersecret',
            'password'
        };
        for (
            ConnectApi.NamedCredentialParameterInput parameter : input.parameters
        ) {
            System.assertEquals(
                false,
                sensitiveParameterNames.contains(
                    parameter.parameterName.toLowerCase()
                ),
                'Endpoint preparation must preserve structural parameters without introducing credential or token parameters.'
            );
        }

        sourceExternalCredential.developerName = 'Security_Observatory_Self_EC';
        ConnectApi.NamedCredentialInput unqualifiedInput = SecurityToolingPreflightService.buildEndpointPreparationNamedCredentialInput(
            baseUrl,
            source
        );
        System.assertEquals(
            'fortmilo__Security_Observatory_Self',
            unqualifiedInput.developerName,
            'The Named Credential input developer name is copied verbatim and is unaffected by the nested reference form.'
        );
        System.assertEquals(1, unqualifiedInput.externalCredentials.size());
        System.assertEquals(
            'Security_Observatory_Self_EC',
            unqualifiedInput.externalCredentials[0].developerName,
            'An already-unqualified External Credential reference is copied verbatim and is never re-qualified.'
        );
    }

    @IsTest
    static void endpointPreparationPreservesNamespacelessAndUnrelatedNames() {
        System.assertEquals(
            'Security_Observatory_Self',
            SecurityToolingPreflightService.resolvePackageDeveloperName(
                'Security_Observatory_Self'
            )
        );
        System.assertEquals(
            'Custom__Thing',
            SecurityToolingPreflightService.resolvePackageDeveloperName(
                'Custom__Thing'
            ),
            'Only the known managed package prefix may be removed.'
        );
    }

    @IsTest
    static void endpointPreparationReturnsBoundedResultsWithoutReadinessMutation() {
        String baseUrl = 'https://subscriber.example.invalid';
        SecurityToolingPreflightService.EndpointPreparationResult success = SecurityToolingPreflightService.buildEndpointPreparationSuccessResult(
            baseUrl
        );

        System.assertEquals(true, success.success);
        System.assertEquals('Endpoints prepared.', success.message);
        System.assertEquals(baseUrl, success.baseUrl);
        System.assertEquals(
            baseUrl + '/services/oauth2/authorize',
            success.authorizeUrl
        );
        System.assertEquals(
            baseUrl + '/services/oauth2/token',
            success.tokenUrl
        );
        System.assertEquals(
            false,
            JSON.serialize(success).contains('READY'),
            'Endpoint preparation must not establish readiness.'
        );

        SecurityToolingPreflightService.simulateEndpointPreparationFailure = true;
        SecurityToolingPreflightService.EndpointPreparationResult failure = SecurityToolingPreflightService.prepareSubscriberEndpoints();
        System.assertEquals(false, failure.success);
        System.assertEquals(
            'Endpoints could not be prepared. Confirm Security Observatory Admin access and review Salesforce Setup, then try again.',
            failure.message
        );
        System.assertEquals(null, failure.baseUrl);
        System.assertEquals(null, failure.authorizeUrl);
        System.assertEquals(null, failure.tokenUrl);
        System.assertEquals(
            'NAMED_CREDENTIAL_UPDATE_FAILED',
            failure.failureCategory
        );
    }

    @IsTest
    static void endpointPreparationSkipsWritesWhenBothEndpointsAlreadyMatch() {
        assertEndpointPreparationWrites(false, false);
    }

    @IsTest
    static void endpointPreparationNoOpSucceedsWhenPrincipalIsAuthenticated() {
        SecurityToolingPreflightService.EndpointPreparationGateway originalEndpointGateway = SecurityToolingPreflightService.endpointPreparationGateway;
        SecurityToolingPreflightService.SetupMetadataGateway originalMetadataGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        try {
            String baseUrl = SecurityToolingPreflightService.normaliseEndpoint(
                URL.getOrgDomainUrl().toExternalForm()
            );
            EndpointPreparationGatewayStub endpointGateway = new EndpointPreparationGatewayStub(
                buildEndpointPreparationEaip(baseUrl, false),
                buildEndpointPreparationNamedCredential(baseUrl, false)
            );
            ConnectApiMetadataGateway metadataGateway = buildConnectApiMetadata(
                ConnectApi.CalloutStatus.Enabled,
                ConnectApi.CredentialAuthenticationStatus.Configured
            );
            SecurityToolingPreflightService.endpointPreparationGateway = endpointGateway;
            SecurityToolingPreflightService.setupMetadataGateway = metadataGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;

            SecurityToolingPreflightService.EndpointPreparationResult result = SecurityToolingPreflightService.prepareSubscriberEndpoints();

            System.assertEquals(true, result.success);
            System.assertEquals(1, endpointGateway.eaipReadCount);
            System.assertEquals(1, endpointGateway.namedCredentialReadCount);
            System.assertEquals(0, metadataGateway.externalCredentialReadCount);
            System.assertEquals(0, endpointGateway.eaipUpdateCount);
            System.assertEquals(0, endpointGateway.namedCredentialUpdateCount);
        } finally {
            SecurityToolingPreflightService.endpointPreparationGateway = originalEndpointGateway;
            SecurityToolingPreflightService.setupMetadataGateway = originalMetadataGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void endpointPreparationProtectsAuthenticatedMismatchBeforeAnyWrite() {
        assertEndpointPreparationProtected(
            ConnectApi.CredentialAuthenticationStatus.Configured,
            'AUTHENTICATED_CONNECTION_PROTECTED'
        );
    }

    @IsTest
    static void endpointPreparationFailsClosedWhenAuthenticationIsUnknown() {
        assertEndpointPreparationProtected(
            ConnectApi.CredentialAuthenticationStatus.Unknown,
            'AUTHENTICATION_STATUS_UNAVAILABLE'
        );
    }

    @IsTest
    static void endpointPreparationUpdatesOnlyEaipWhenOnlyEaipDiffers() {
        assertEndpointPreparationWrites(true, false);
    }

    @IsTest
    static void endpointPreparationUpdatesOnlyNamedCredentialWhenOnlyItDiffers() {
        assertEndpointPreparationWrites(false, true);
    }

    @IsTest
    static void endpointPreparationUpdatesBothResourcesWhenBothDiffer() {
        assertEndpointPreparationWrites(true, true);
    }

    @IsTest
    static void endpointPreparationRepairsOnlyNamedCredentialAfterAuthOrReady() {
        SecurityToolingPreflightService.EndpointPreparationGateway originalEndpointGateway = SecurityToolingPreflightService.endpointPreparationGateway;
        SecurityToolingPreflightService.SetupMetadataGateway originalMetadataGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        try {
            String baseUrl = SecurityToolingPreflightService.normaliseEndpoint(
                URL.getOrgDomainUrl().toExternalForm()
            );
            for (Boolean everReady : new List<Boolean>{ false, true }) {
                EndpointPreparationGatewayStub gateway = new EndpointPreparationGatewayStub(
                    buildEndpointPreparationEaip(baseUrl, false),
                    buildEndpointPreparationNamedCredential(baseUrl, true)
                );
                ConnectApiMetadataGateway metadataGateway = buildConnectApiMetadata(
                    ConnectApi.CalloutStatus.Enabled,
                    ConnectApi.CredentialAuthenticationStatus.Configured
                );
                SecurityToolingPreflightService.endpointPreparationGateway = gateway;
                SecurityToolingPreflightService.setupMetadataGateway = metadataGateway;
                SecurityToolingPreflightService.hasEverReachedReadyOverride = everReady;

                SecurityToolingPreflightService.EndpointPreparationResult result = SecurityToolingPreflightService.prepareSubscriberEndpoints();

                System.assertEquals(true, result.success);
                System.assertEquals(true, result.namedCredentialUpdated);
                System.assertEquals(0, gateway.eaipUpdateCount);
                System.assertEquals(1, gateway.namedCredentialUpdateCount);
                System.assertEquals(
                    0,
                    metadataGateway.externalCredentialReadCount
                );
                System.assertEquals(
                    everReady,
                    SecurityToolingPreflightService.hasEverReachedReadyOverride,
                    'NC repair must not change the historical READY marker.'
                );
            }
        } finally {
            SecurityToolingPreflightService.endpointPreparationGateway = originalEndpointGateway;
            SecurityToolingPreflightService.setupMetadataGateway = originalMetadataGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void endpointPreparationProtectsEaipBeforeNcWriteAfterAuthOrReady() {
        SecurityToolingPreflightService.EndpointPreparationGateway originalGateway = SecurityToolingPreflightService.endpointPreparationGateway;
        SecurityToolingPreflightService.SetupMetadataGateway originalMetadataGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        try {
            String baseUrl = SecurityToolingPreflightService.normaliseEndpoint(
                URL.getOrgDomainUrl().toExternalForm()
            );
            for (Boolean everReady : new List<Boolean>{ false, true }) {
                EndpointPreparationGatewayStub gateway = new EndpointPreparationGatewayStub(
                    buildEndpointPreparationEaip(baseUrl, true),
                    buildEndpointPreparationNamedCredential(baseUrl, true)
                );
                SecurityToolingPreflightService.endpointPreparationGateway = gateway;
                SecurityToolingPreflightService.setupMetadataGateway = buildConnectApiMetadata(
                    ConnectApi.CalloutStatus.Enabled,
                    ConnectApi.CredentialAuthenticationStatus.Configured
                );
                SecurityToolingPreflightService.hasEverReachedReadyOverride = everReady;

                SecurityToolingPreflightService.EndpointPreparationResult result = SecurityToolingPreflightService.prepareSubscriberEndpoints();

                System.assertEquals(false, result.success);
                System.assertEquals(
                    everReady
                        ? 'READY_ALREADY_REACHED'
                        : 'AUTHENTICATED_CONNECTION_PROTECTED',
                    result.failureCategory
                );
                System.assertEquals(0, gateway.eaipUpdateCount);
                System.assertEquals(0, gateway.namedCredentialUpdateCount);
            }
        } finally {
            SecurityToolingPreflightService.endpointPreparationGateway = originalGateway;
            SecurityToolingPreflightService.setupMetadataGateway = originalMetadataGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void endpointComparisonAndDtoUseSameNormalisedRepairRule() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        SecurityToolingPreflightService.EndpointPreparationGateway originalEndpointGateway = SecurityToolingPreflightService.endpointPreparationGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        try {
            String baseUrl = SecurityToolingPreflightService.normaliseEndpoint(
                URL.getOrgDomainUrl().toExternalForm()
            );
            ConnectApiMetadataGateway gateway = buildConnectApiMetadata(
                ConnectApi.CalloutStatus.Enabled,
                ConnectApi.CredentialAuthenticationStatus.Configured
            );
            SecurityToolingPreflightService.setupMetadataGateway = gateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = true;
            gateway.eaip.authorizeUrl =
                gateway.eaip.authorizeUrl.toUpperCase() + '/';
            gateway.eaip.tokenUrl = gateway.eaip.tokenUrl.toUpperCase() + '/';
            System.assertEquals(
                'Configured',
                SecurityToolingPreflightService.getSetupReadiness(true, true)
                    .endpointStatus
            );
            System.assertEquals(
                false,
                SecurityToolingPreflightService.getSetupReadiness(true, true)
                    .endpointPreparationAvailable
            );
            ConnectApi.ExternalAuthIdentityProvider normalisedEaip = buildEndpointPreparationEaip(
                baseUrl,
                false
            );
            normalisedEaip.authorizeUrl =
                normalisedEaip.authorizeUrl.toUpperCase() + '/';
            normalisedEaip.tokenUrl =
                normalisedEaip.tokenUrl.toUpperCase() + '/';
            ConnectApi.NamedCredential normalisedNamedCredential = buildEndpointPreparationNamedCredential(
                baseUrl,
                false
            );
            normalisedNamedCredential.calloutUrl = baseUrl.toUpperCase() + '/';
            EndpointPreparationGatewayStub preparationGateway = new EndpointPreparationGatewayStub(
                normalisedEaip,
                normalisedNamedCredential
            );
            SecurityToolingPreflightService.endpointPreparationGateway = preparationGateway;
            System.assertEquals(
                true,
                SecurityToolingPreflightService.prepareSubscriberEndpoints()
                    .success
            );
            System.assertEquals(0, preparationGateway.eaipUpdateCount);
            System.assertEquals(
                0,
                preparationGateway.namedCredentialUpdateCount
            );

            gateway.namedCredential.calloutUrl = 'https://different.example.invalid';
            SecurityToolingPreflightService.SetupReadinessResult ncOnly = SecurityToolingPreflightService.getSetupReadiness(
                true,
                true
            );
            System.assertEquals('Problem', ncOnly.endpointStatus);
            System.assertEquals(true, ncOnly.endpointPreparationAvailable);

            gateway.eaip.tokenUrl = 'https://different.example.invalid/services/oauth2/token';
            System.assertEquals(
                false,
                SecurityToolingPreflightService.getSetupReadiness(true, true)
                    .endpointPreparationAvailable,
                'Protected EAIP mismatch blocks even a simultaneous NC mismatch.'
            );
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            gateway.externalCredential.principals[0]
                .authenticationStatus = ConnectApi.CredentialAuthenticationStatus.NotConfigured;
            System.assertEquals(
                true,
                SecurityToolingPreflightService.getSetupReadiness(true, true)
                    .endpointPreparationAvailable
            );
            System.assertEquals(
                false,
                SecurityToolingPreflightService.getSetupReadiness(false, true)
                    .endpointPreparationAvailable
            );
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.endpointPreparationGateway = originalEndpointGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void endpointPreparationDoesNotRepairAfterReady() {
        SecurityToolingPreflightService.EndpointPreparationGateway originalGateway = SecurityToolingPreflightService.endpointPreparationGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        try {
            String baseUrl = SecurityToolingPreflightService.normaliseEndpoint(
                URL.getOrgDomainUrl().toExternalForm()
            );
            EndpointPreparationGatewayStub gateway = new EndpointPreparationGatewayStub(
                buildEndpointPreparationEaip(baseUrl, true),
                buildEndpointPreparationNamedCredential(baseUrl, true)
            );
            SecurityToolingPreflightService.endpointPreparationGateway = gateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = true;

            SecurityToolingPreflightService.EndpointPreparationResult result = SecurityToolingPreflightService.prepareSubscriberEndpoints();

            System.assertEquals(false, result.success);
            System.assertEquals(
                'READY_ALREADY_REACHED',
                result.failureCategory
            );
            System.assertEquals(1, gateway.eaipReadCount);
            System.assertEquals(1, gateway.namedCredentialReadCount);
            System.assertEquals(0, gateway.eaipUpdateCount);
            System.assertEquals(0, gateway.namedCredentialUpdateCount);
        } finally {
            SecurityToolingPreflightService.endpointPreparationGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    private static void assertEndpointPreparationProtected(
        ConnectApi.CredentialAuthenticationStatus authenticationStatus,
        String expectedFailureCategory
    ) {
        SecurityToolingPreflightService.EndpointPreparationGateway originalEndpointGateway = SecurityToolingPreflightService.endpointPreparationGateway;
        SecurityToolingPreflightService.SetupMetadataGateway originalMetadataGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        try {
            String baseUrl = SecurityToolingPreflightService.normaliseEndpoint(
                URL.getOrgDomainUrl().toExternalForm()
            );
            EndpointPreparationGatewayStub endpointGateway = new EndpointPreparationGatewayStub(
                buildEndpointPreparationEaip(baseUrl, true),
                buildEndpointPreparationNamedCredential(baseUrl, true)
            );
            ConnectApiMetadataGateway metadataGateway = buildConnectApiMetadata(
                ConnectApi.CalloutStatus.Enabled,
                authenticationStatus
            );
            SecurityToolingPreflightService.endpointPreparationGateway = endpointGateway;
            SecurityToolingPreflightService.setupMetadataGateway = metadataGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;

            SecurityToolingPreflightService.EndpointPreparationResult result = SecurityToolingPreflightService.prepareSubscriberEndpoints();

            System.assertEquals(false, result.success);
            System.assertEquals(
                expectedFailureCategory,
                result.failureCategory
            );
            System.assert(result.message.contains('Salesforce Setup'));
            System.assertEquals(null, result.baseUrl);
            System.assertEquals(null, result.authorizeUrl);
            System.assertEquals(null, result.tokenUrl);
            System.assertEquals(1, endpointGateway.eaipReadCount);
            System.assertEquals(1, endpointGateway.namedCredentialReadCount);
            System.assertEquals(1, metadataGateway.externalCredentialReadCount);
            System.assertEquals(0, endpointGateway.eaipUpdateCount);
            System.assertEquals(0, endpointGateway.namedCredentialUpdateCount);
        } finally {
            SecurityToolingPreflightService.endpointPreparationGateway = originalEndpointGateway;
            SecurityToolingPreflightService.setupMetadataGateway = originalMetadataGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void setupRecordLinksUseOnlyExpectedRuntimeIds() {
        System.assertEquals(
            '/lightning/setup/NamedCredential/ExternalAuthIdentityProvider/1IP000000000001AAA/view',
            SecurityToolingPreflightService.buildEaipSetupUrl(
                '1IP000000000001AAA'
            )
        );
        System.assertEquals(
            '/lightning/setup/NamedCredential/0XA000000000001AAA/view',
            SecurityToolingPreflightService.buildNamedCredentialSetupUrl(
                '0XA000000000001AAA'
            )
        );
        for (
            String unsafeId : new List<String>{
                null,
                '1IP000000000001AAA?unexpected=value',
                '0XA000000000001AAA/other',
                '001000000000001AAA'
            }
        ) {
            System.assertEquals(
                null,
                SecurityToolingPreflightService.buildEaipSetupUrl(unsafeId)
            );
            System.assertEquals(
                null,
                SecurityToolingPreflightService.buildNamedCredentialSetupUrl(
                    unsafeId
                )
            );
        }
    }

    private static void assertEndpointPreparationWrites(
        Boolean eaipShouldDiffer,
        Boolean namedCredentialShouldDiffer
    ) {
        SecurityToolingPreflightService.EndpointPreparationGateway originalGateway = SecurityToolingPreflightService.endpointPreparationGateway;
        SecurityToolingPreflightService.SetupMetadataGateway originalMetadataGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalSimulatedFailure = SecurityToolingPreflightService.simulateEndpointPreparationFailure;
        try {
            String baseUrl = SecurityToolingPreflightService.normaliseEndpoint(
                URL.getOrgDomainUrl().toExternalForm()
            );
            EndpointPreparationGatewayStub gateway = new EndpointPreparationGatewayStub(
                buildEndpointPreparationEaip(baseUrl, eaipShouldDiffer == true),
                buildEndpointPreparationNamedCredential(
                    baseUrl,
                    namedCredentialShouldDiffer == true
                )
            );
            SecurityToolingPreflightService.endpointPreparationGateway = gateway;
            ConnectApiMetadataGateway metadataGateway = buildConnectApiMetadata(
                ConnectApi.CalloutStatus.Disabled,
                ConnectApi.CredentialAuthenticationStatus.NotConfigured
            );
            SecurityToolingPreflightService.setupMetadataGateway = metadataGateway;
            SecurityToolingPreflightService.simulateEndpointPreparationFailure = false;

            SecurityToolingPreflightService.EndpointPreparationResult result = SecurityToolingPreflightService.prepareSubscriberEndpoints();

            System.assertEquals(true, result.success);
            System.assertEquals(1, gateway.eaipReadCount);
            System.assertEquals(1, gateway.namedCredentialReadCount);
            System.assertEquals(
                eaipShouldDiffer == true ? 1 : 0,
                metadataGateway.externalCredentialReadCount
            );
            System.assertEquals(
                namedCredentialShouldDiffer == true,
                result.namedCredentialUpdated
            );
            System.assertEquals(
                eaipShouldDiffer == true ? 1 : 0,
                gateway.eaipUpdateCount,
                'Only an EAIP endpoint mismatch may write the EAIP.'
            );
            System.assertEquals(
                namedCredentialShouldDiffer == true ? 1 : 0,
                gateway.namedCredentialUpdateCount,
                'Only a Named Credential endpoint mismatch may write the Named Credential.'
            );
        } finally {
            SecurityToolingPreflightService.endpointPreparationGateway = originalGateway;
            SecurityToolingPreflightService.setupMetadataGateway = originalMetadataGateway;
            SecurityToolingPreflightService.simulateEndpointPreparationFailure = originalSimulatedFailure;
        }
    }

    private static ConnectApi.ExternalAuthIdentityProvider buildEndpointPreparationEaip(
        String baseUrl,
        Boolean differs
    ) {
        ConnectApi.ExternalAuthIdentityProvider source = new ConnectApi.ExternalAuthIdentityProvider();
        source.fullName = 'fortmilo__Security_Observatory_Self_EAIP';
        source.label = 'Security Observatory Self-Callout Identity Provider';
        source.description = 'Test-only structural EAIP.';
        source.authenticationProtocol = ConnectApi.IdentityProviderAuthProtocol.OAuth;
        source.authenticationFlow = ConnectApi.IdentityProviderAuthFlow.AuthorizationCode;
        source.authorizeUrl = differs == true
            ? 'https://different.example.invalid/services/oauth2/authorize'
            : SecurityToolingPreflightService.buildEndpointPreparationAuthorizeUrl(
                  baseUrl
              );
        source.tokenUrl = differs == true
            ? 'https://different.example.invalid/services/oauth2/token'
            : SecurityToolingPreflightService.buildEndpointPreparationTokenUrl(
                  baseUrl
              );
        source.parameters = new List<ConnectApi.ExternalAuthIdentityProviderParameter>();
        return source;
    }

    private static ConnectApi.NamedCredential buildEndpointPreparationNamedCredential(
        String baseUrl,
        Boolean differs
    ) {
        ConnectApi.NamedCredential source = new ConnectApi.NamedCredential();
        source.developerName = 'fortmilo__Security_Observatory_Self';
        source.masterLabel = 'Security Observatory Self';
        source.description = 'Test-only structural Named Credential.';
        source.type = ConnectApi.NamedCredentialType.SecuredEndpoint;
        source.calloutUrl = differs == true
            ? 'https://different.example.invalid'
            : baseUrl;
        ConnectApi.NamedCredentialCalloutOptions options = new ConnectApi.NamedCredentialCalloutOptions();
        options.allowMergeFieldsInBody = false;
        options.allowMergeFieldsInHeader = false;
        options.generateAuthorizationHeader = true;
        source.calloutOptions = options;
        source.parameters = new List<ConnectApi.NamedCredentialParameter>();
        source.externalCredentials = new List<ConnectApi.ExternalCredential>();
        return source;
    }

    private static Security_Scan__c createScanWithoutRetention() {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-1);
        scan.CompletedAt__c = System.now();
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Preflight Test Org';
        scan.CorrelationId__c = 'PREFLIGHT-PERSIST-TEST';
        scan.Summary__c = 'Tooling preflight persistence test.';
        scan.RetainUntil__c = null;
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    @IsTest
    static void readsCalloutStatusWithoutToolingOrMutation() {
        for (
            ConnectApi.CalloutStatus status : new List<ConnectApi.CalloutStatus>{
                ConnectApi.CalloutStatus.Enabled,
                ConnectApi.CalloutStatus.Disabled,
                null
            }
        ) {
            ConnectApiMetadataGateway gateway = buildConnectApiMetadata(
                status,
                ConnectApi.CredentialAuthenticationStatus.NotConfigured
            );
            SecurityToolingPreflightService.SetupReadinessResult result = inspectConnectApiMetadata(
                gateway
            );
            System.assertEquals(
                status == null
                    ? 'Not currently checked'
                    : status == ConnectApi.CalloutStatus.Enabled
                          ? 'Enabled'
                          : 'Action required',
                result.calloutEnableStatus
            );
            System.assertEquals(
                status,
                gateway.namedCredential.calloutStatus,
                'Readiness inspection must never modify the callout setting.'
            );
        }
    }

    @IsTest
    static void readsExactNamedPrincipalConfiguredAndNotConfiguredStatus() {
        for (
            ConnectApi.CredentialAuthenticationStatus status : new List<ConnectApi.CredentialAuthenticationStatus>{
                ConnectApi.CredentialAuthenticationStatus.Configured,
                ConnectApi.CredentialAuthenticationStatus.NotConfigured,
                ConnectApi.CredentialAuthenticationStatus.Unknown,
                null
            }
        ) {
            ConnectApiMetadataGateway gateway = buildConnectApiMetadata(
                ConnectApi.CalloutStatus.Enabled,
                status
            );
            SecurityToolingPreflightService.SetupReadinessResult result = inspectConnectApiMetadata(
                gateway
            );
            System.assertEquals(
                status == ConnectApi.CredentialAuthenticationStatus.Configured
                    ? 'Authenticated'
                    : status ==
                          ConnectApi.CredentialAuthenticationStatus.NotConfigured
                          ? 'Action required'
                          : 'Not currently checked',
                result.oauthAuthenticationStatus
            );
            System.assertEquals(
                status == ConnectApi.CredentialAuthenticationStatus.Configured
                    ? SecurityToolingPreflightService.SETUP_STATE_TOOLING_SMOKE_REQUIRED
                    : SecurityToolingPreflightService.SETUP_STATE_AUTHENTICATION_REQUIRED,
                result.state
            );
            System.assertEquals(
                status,
                gateway.externalCredential.principals[0].authenticationStatus
            );
        }
    }

    @IsTest
    static void aggregateConfiguredNeverSubstitutesForExpectedPrincipal() {
        ConnectApiMetadataGateway gateway = buildConnectApiMetadata(
            ConnectApi.CalloutStatus.Enabled,
            ConnectApi.CredentialAuthenticationStatus.NotConfigured
        );
        gateway.externalCredential.authenticationStatus = ConnectApi.CredentialAuthenticationStatus.Configured;
        System.assertEquals(
            'Action required',
            inspectConnectApiMetadata(gateway).oauthAuthenticationStatus
        );
        gateway.externalCredential.principals[0]
            .authenticationStatus = ConnectApi.CredentialAuthenticationStatus.Configured;
        gateway.externalCredential.principals[0]
            .principalName = 'Other_Principal';
        System.assertEquals(
            'Action required',
            inspectConnectApiMetadata(gateway).oauthAuthenticationStatus
        );
        gateway.externalCredential.principals[0]
            .principalName = 'fortmilo__Security_Observatory_Self_Principal';
        System.assertEquals(
            'Authenticated',
            inspectConnectApiMetadata(gateway).oauthAuthenticationStatus
        );
        gateway.externalCredential.principals[0]
            .principalType = ConnectApi.CredentialPrincipalType.PerUserPrincipal;
        System.assertEquals(
            'Action required',
            inspectConnectApiMetadata(gateway).oauthAuthenticationStatus
        );
        gateway.externalCredential.principals = null;
        System.assertEquals(
            'Action required',
            inspectConnectApiMetadata(gateway).oauthAuthenticationStatus
        );
        gateway.externalCredential = null;
        System.assertEquals(
            'Action required',
            inspectConnectApiMetadata(gateway).oauthAuthenticationStatus
        );
    }

    @IsTest
    static void contradictoryAggregateAndPrincipalStatusFailsClosed() {
        ConnectApiMetadataGateway gateway = buildConnectApiMetadata(
            ConnectApi.CalloutStatus.Enabled,
            ConnectApi.CredentialAuthenticationStatus.Configured
        );
        gateway.externalCredential.authenticationStatus = ConnectApi.CredentialAuthenticationStatus.NotConfigured;
        System.assertEquals(
            'Not currently checked',
            inspectConnectApiMetadata(gateway).oauthAuthenticationStatus
        );
    }

    @IsTest
    static void connectApiInspectionExceptionsFailClosedWithoutRawErrors() {
        ConnectApiMetadataGateway gateway = buildConnectApiMetadata(
            ConnectApi.CalloutStatus.Enabled,
            ConnectApi.CredentialAuthenticationStatus.Configured
        );
        gateway.failNamedCredential = true;
        SecurityToolingPreflightService.SetupReadinessResult result = inspectConnectApiMetadata(
            gateway
        );
        System.assertEquals('Not inspected', result.endpointStatus);
        System.assertEquals(
            'Not currently checked',
            result.calloutEnableStatus
        );
        System.assertEquals('Authenticated', result.oauthAuthenticationStatus);
        gateway.failExternalCredential = true;
        result = inspectConnectApiMetadata(gateway);
        System.assertEquals(
            'Not currently checked',
            result.oauthAuthenticationStatus
        );
        System.assertEquals('Not inspected', result.packageComponentsStatus);
        System.assert(
            !JSON.serialize(result).contains('synthetic platform diagnostic')
        );
        gateway.failNamedCredential = false;
        gateway.namedCredential = null;
        System.assertEquals(
            'Not currently checked',
            inspectConnectApiMetadata(gateway).calloutEnableStatus
        );
    }

    @IsTest
    static void everyMetadataOnlyCombinationRemainsNonReady() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        Integer callsBefore = SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount;
        Integer dmlBefore = Limits.getDmlStatements();
        Integer combinations = 0;
        try {
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            List<Boolean> states = new List<Boolean>{ true, false, null };
            for (Boolean namedPresent : states) {
                for (Boolean externalPresent : states) {
                    for (Boolean endpointMatches : states) {
                        for (Boolean callouts : states) {
                            for (Boolean authenticated : states) {
                                SecurityToolingPreflightService.SetupMetadataSnapshot snapshot = buildMetadata(
                                    namedPresent,
                                    externalPresent,
                                    endpointMatches
                                );
                                snapshot.calloutsEnabled = callouts;
                                snapshot.oauthConnectionVerified = authenticated;
                                SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
                                    snapshot
                                );
                                SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.getSetupReadiness(
                                    true,
                                    true
                                );
                                System.assertNotEquals(
                                    SecurityToolingPreflightService.SETUP_STATE_READY,
                                    result.state
                                );
                                System.assertEquals(
                                    false,
                                    result.hasEverReachedReady
                                );
                                System.assertEquals(
                                    false,
                                    result.runScanAvailable
                                );
                                System.assertEquals(
                                    false,
                                    result.verificationAttempted
                                );
                                combinations++;
                            }
                        }
                    }
                }
            }
            System.assertEquals(243, combinations);
            System.assertEquals(
                callsBefore,
                SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount
            );
            System.assertEquals(dmlBefore, Limits.getDmlStatements());
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void livePreflightDoesNotReplaceConnectApiStatusEvidence() {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        SecurityToolingPreflightService.PreflightResult originalPreflight = SecurityToolingPreflightService.testPreflightResult;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        try {
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.setupMetadataGateway = buildConnectApiMetadata(
                ConnectApi.CalloutStatus.Enabled,
                ConnectApi.CredentialAuthenticationStatus.Configured
            );
            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                false,
                SecurityToolingPreflightService.CLASSIFICATION_CALLOUT_DISABLED,
                null,
                false
            );
            SecurityToolingPreflightService.SetupReadinessResult disabled = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );
            System.assertEquals('Enabled', disabled.calloutEnableStatus);
            System.assertEquals(false, disabled.runScanAvailable);
            SecurityToolingPreflightService.testPreflightResult = buildPreflight(
                false,
                SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED,
                401,
                true
            );
            SecurityToolingPreflightService.SetupReadinessResult unauthenticated = SecurityToolingPreflightService.verifySetupReadiness(
                true,
                true
            );
            System.assertEquals(
                'Authenticated',
                unauthenticated.oauthAuthenticationStatus
            );
            System.assertEquals(false, unauthenticated.runScanAvailable);
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.testPreflightResult = originalPreflight;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void realToolingSuccessDoesNotFabricateChecklistCompletion() {
        SecurityToolingPreflightService.setupMetadataGateway = buildConnectApiMetadata(
            ConnectApi.CalloutStatus.Disabled,
            ConnectApi.CredentialAuthenticationStatus.NotConfigured
        );
        SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
        SecurityToolingPreflightService.persistReadyMarkerOverride = true;
        SecurityToolingPreflightService.testPreflightResult = buildPreflight(
            true,
            SecurityToolingPreflightService.CLASSIFICATION_AVAILABLE,
            200,
            false
        );
        SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.verifySetupReadiness(
            true,
            true
        );
        // READY has real Tooling authority, while the separately observed
        // configuration statuses are preserved even if the observations differ.
        System.assertEquals('READY', result.state);
        System.assertEquals('Verified', result.toolingConnectionStatus);
        System.assertEquals('Action required', result.calloutEnableStatus);
        System.assertEquals(
            'Action required',
            result.oauthAuthenticationStatus
        );
    }

    private static ConnectApiMetadataGateway buildConnectApiMetadata(
        ConnectApi.CalloutStatus calloutState,
        ConnectApi.CredentialAuthenticationStatus authenticationState
    ) {
        ConnectApiMetadataGateway gateway = new ConnectApiMetadataGateway();
        gateway.eaip = new ConnectApi.ExternalAuthIdentityProvider();
        gateway.eaip.authorizeUrl =
            URL.getOrgDomainUrl().toExternalForm() +
            '/services/oauth2/authorize';
        gateway.eaip.tokenUrl =
            URL.getOrgDomainUrl().toExternalForm() + '/services/oauth2/token';
        gateway.namedCredential = new ConnectApi.NamedCredential();
        gateway.namedCredential.calloutUrl = URL.getOrgDomainUrl()
            .toExternalForm();
        gateway.namedCredential.calloutStatus = calloutState;
        gateway.externalCredential = new ConnectApi.ExternalCredential();
        gateway.externalCredential.authenticationStatus = authenticationState;
        ConnectApi.ExternalCredentialPrincipal principal = new ConnectApi.ExternalCredentialPrincipal();
        principal.principalName = 'Security_Observatory_Self_Principal';
        principal.principalType = ConnectApi.CredentialPrincipalType.NamedPrincipal;
        principal.authenticationStatus = authenticationState;
        gateway.externalCredential.principals = new List<ConnectApi.ExternalCredentialPrincipal>{
            principal
        };
        return gateway;
    }

    private static SecurityToolingPreflightService.SetupReadinessResult inspectConnectApiMetadata(
        ConnectApiMetadataGateway gateway
    ) {
        SecurityToolingPreflightService.SetupMetadataGateway originalGateway = SecurityToolingPreflightService.setupMetadataGateway;
        Boolean originalEverReady = SecurityToolingPreflightService.hasEverReachedReadyOverride;
        Integer callsBefore = SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount;
        Integer dmlBefore = Limits.getDmlStatements();
        try {
            SecurityToolingPreflightService.setupMetadataGateway = gateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
            SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.getSetupReadiness(
                true,
                true
            );
            System.assertNotEquals(
                SecurityToolingPreflightService.SETUP_STATE_READY,
                result.state
            );
            System.assertEquals(false, result.hasEverReachedReady);
            System.assertEquals(false, result.runScanAvailable);
            System.assertEquals(false, result.verificationAttempted);
            System.assertEquals(
                callsBefore,
                SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount
            );
            System.assertEquals(dmlBefore, Limits.getDmlStatements());
            assertSafeReadinessResult(result);
            System.assert(!JSON.serialize(result).contains('https://'));
            System.assert(!JSON.serialize(result).contains('principalName'));
            System.assert(!JSON.serialize(result).contains('credentials'));
            return result;
        } finally {
            SecurityToolingPreflightService.setupMetadataGateway = originalGateway;
            SecurityToolingPreflightService.hasEverReachedReadyOverride = originalEverReady;
        }
    }

    @IsTest
    static void stepThreeToolingRequestUsesResolvedManagedAndSourceEndpoints() {
        Test.setMock(
            HttpCalloutMock.class,
            new PreflightMock(200, SAFE_TOOLING_QUERY_BODY)
        );

        Test.startTest();
        SecuritySelfCalloutEndpoint.namespacePrefixOverride = 'fortmilo';
        SecurityToolingPreflightService.PreflightResult managedResult = SecurityToolingPreflightService.checkSelfCalloutAccess();
        SecuritySelfCalloutEndpoint.namespacePrefixOverride = '';
        SecurityToolingPreflightService.PreflightResult sourceResult = SecurityToolingPreflightService.checkSelfCalloutAccess();
        Test.stopTest();

        System.assertEquals(2, recordedEndpoints.size());
        System.assert(
            recordedEndpoints[0]
                .startsWith(
                    MANAGED_SELF_CALLOUT_PREFIX + TOOLING_QUERY_REQUEST_PATH
                ),
            'Managed Step 3 must send the real Tooling request through the namespace-qualified Named Credential; beta 1.0.0.13 proved the bare reference fails before HTTP.'
        );
        System.assert(
            recordedEndpoints[1]
                .startsWith(
                    SOURCE_SELF_CALLOUT_PREFIX + TOOLING_QUERY_REQUEST_PATH
                ),
            'Source Step 3 must keep the bare Named Credential reference.'
        );
        System.assertEquals(true, managedResult.available);
        System.assertEquals(true, sourceResult.available);
        assertNoRawSensitiveValues(managedResult.safeMessage);
        assertNoRawSensitiveValues(sourceResult.safeMessage);
    }

    @IsTest
    static void verifyReadinessReachesReadyThroughResolvedManagedEndpoint() {
        SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
            buildMetadata(true, true, true)
        );
        SecurityToolingPreflightService.hasEverReachedReadyOverride = false;
        SecurityToolingPreflightService.persistReadyMarkerOverride = true;
        SecuritySelfCalloutEndpoint.namespacePrefixOverride = 'fortmilo';
        Test.setMock(
            HttpCalloutMock.class,
            new PreflightMock(200, SAFE_TOOLING_QUERY_BODY)
        );

        Test.startTest();
        SecurityToolingPreflightService.SetupReadinessResult ready = SecurityToolingPreflightService.verifySetupReadiness(
            true,
            true
        );
        Test.stopTest();

        System.assertEquals(
            SecurityToolingPreflightService.SETUP_STATE_READY,
            ready.state
        );
        System.assertEquals('Verified', ready.toolingConnectionStatus);
        System.assertEquals(
            1,
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount,
            'READY still requires the real Tooling request.'
        );
        System.assertEquals(1, recordedEndpoints.size());
        System.assert(
            recordedEndpoints[0]
                .startsWith(
                    MANAGED_SELF_CALLOUT_PREFIX + TOOLING_QUERY_REQUEST_PATH
                ),
            'Step 3 Verify must reach READY only through the namespace-qualified managed Named Credential.'
        );
        assertSafeReadinessResult(ready);
    }

    @IsTest
    static void managedInspectionTargetsUseQualifiedPackageIdentities() {
        SecurityToolingPreflightService.lastNamedCredentialInspectionTarget = null;
        SecurityToolingPreflightService.lastExternalCredentialInspectionTarget = null;
        ProductionInspectionProbeGateway gateway = new ProductionInspectionProbeGateway();
        Integer failClosedCount = 0;

        try {
            gateway.probeNamedCredential();
            System.assert(
                false,
                'Production inspection must fail closed under test.'
            );
        } catch (System.CalloutException expectedException) {
            failClosedCount++;
        }
        try {
            gateway.probeExternalCredential();
            System.assert(
                false,
                'Production inspection must fail closed under test.'
            );
        } catch (System.CalloutException expectedException) {
            failClosedCount++;
        }

        System.assertEquals(2, failClosedCount);
        System.assertEquals(
            'fortmilo__Security_Observatory_Self',
            SecurityToolingPreflightService.lastNamedCredentialInspectionTarget,
            'Managed Named Credential inspection must target the namespace-qualified package identity; the bare developer name was runtime-proven to fail.'
        );
        System.assertEquals(
            'fortmilo__Security_Observatory_Self_EC',
            SecurityToolingPreflightService.lastExternalCredentialInspectionTarget,
            'Managed External Credential inspection must target the namespace-qualified package identity; the bare developer name was runtime-proven to fail.'
        );
        System.assertEquals(
            'Security_Observatory_Self',
            SecurityToolingPreflightService.resolvePackageDeveloperName(
                SecurityToolingPreflightService.lastNamedCredentialInspectionTarget
            ),
            'Principal-name comparison keeps normalising the package prefix; the inspection target change must not alter it.'
        );
    }

    private class ProductionInspectionProbeGateway extends SecurityToolingPreflightService.SetupMetadataGateway {
        ConnectApi.NamedCredential probeNamedCredential() {
            return getNamedCredentialForInspection();
        }
        ConnectApi.ExternalCredential probeExternalCredential() {
            return getExternalCredentialForInspection();
        }
    }

    private class ConnectApiMetadataGateway extends SecurityToolingPreflightService.SetupMetadataGateway {
        ConnectApi.ExternalAuthIdentityProvider eaip;
        Boolean failEaip = false;
        ConnectApi.NamedCredential namedCredential;
        ConnectApi.ExternalCredential externalCredential;
        Boolean failNamedCredential = false;
        Boolean failExternalCredential = false;
        Integer externalCredentialReadCount = 0;
        protected override ConnectApi.ExternalAuthIdentityProvider getEaipForInspection() {
            if (failEaip)
                throw new MetadataInspectionException(
                    'synthetic platform diagnostic'
                );
            return eaip;
        }
        protected override ConnectApi.NamedCredential getNamedCredentialForInspection() {
            if (failNamedCredential)
                throw new MetadataInspectionException(
                    'synthetic platform diagnostic'
                );
            return namedCredential;
        }
        protected override ConnectApi.ExternalCredential getExternalCredentialForInspection() {
            externalCredentialReadCount++;
            if (failExternalCredential)
                throw new MetadataInspectionException(
                    'synthetic platform diagnostic'
                );
            return externalCredential;
        }
    }

    @IsTest
    static void callbackUsesActualEaipAndNeverEstablishesReady() {
        ConnectApiMetadataGateway gateway = buildConnectApiMetadata(
            ConnectApi.CalloutStatus.Enabled,
            ConnectApi.CredentialAuthenticationStatus.Configured
        );
        String callback =
            URL.getOrgDomainUrl().toExternalForm() +
            '/services/extidp/callback';
        gateway.eaip.callbackUrl = callback;
        gateway.eaip.id = '1IP000000000001AAA';
        gateway.namedCredential.id = '0XA000000000001AAA';
        SecurityToolingPreflightService.setupMetadataGateway = gateway;
        Integer callsBefore = SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount;
        SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.getSetupReadiness(
            true,
            true
        );
        System.assertEquals(callback, result.eaipCallbackUrl);
        System.assertEquals(
            '/lightning/setup/NamedCredential/ExternalAuthIdentityProvider/1IP000000000001AAA/view',
            result.eaipSetupUrl
        );
        System.assertEquals(
            '/lightning/setup/NamedCredential/0XA000000000001AAA/view',
            result.namedCredentialSetupUrl
        );
        System.assertEquals('Configured', result.endpointStatus);
        System.assertEquals('Enabled', result.calloutEnableStatus);
        System.assertEquals('Authenticated', result.oauthAuthenticationStatus);
        System.assertEquals(false, result.runScanAvailable);
        System.assertEquals(false, result.hasEverReachedReady);
        System.assertEquals(
            callsBefore,
            SecurityToolingPreflightService.checkSelfCalloutAccessInvocationCount
        );
        Integer readsBefore = SecurityToolingPreflightService.setupMetadataGatewayInvocationCount;
        result = SecurityToolingPreflightService.getSetupReadiness(
            false,
            false
        );
        System.assertEquals(null, result.eaipCallbackUrl);
        System.assertEquals(null, result.eaipStatusMessage);
        System.assertEquals(null, result.eaipSetupUrl);
        System.assertEquals(null, result.namedCredentialSetupUrl);
        System.assertEquals(
            readsBefore,
            SecurityToolingPreflightService.setupMetadataGatewayInvocationCount
        );
    }

    @IsTest
    static void callbackFailsClosedWithoutLeakingUnexpectedUrlParts() {
        String origin = URL.getOrgDomainUrl().toExternalForm();
        String valid = origin + '/services/extidp/callback';
        System.assertEquals(
            valid,
            SecurityToolingPreflightService.safeEaipCallbackUrl(valid)
        );
        for (
            String invalid : new List<String>{
                null,
                '',
                'not a URL',
                valid + '?unexpected=value',
                valid + '#fragment',
                origin + '/other',
                valid.replace('https:', 'http:'),
                valid.replace('https://', 'https://unexpected@'),
                'https://example.invalid/services/extidp/callback',
                origin + ':8443/services/extidp/callback'
            }
        ) {
            System.assertEquals(
                null,
                SecurityToolingPreflightService.safeEaipCallbackUrl(invalid)
            );
        }
    }

    @IsTest
    static void eaipReadFailureAndEndpointMismatchRemainUnconfirmed() {
        ConnectApiMetadataGateway gateway = buildConnectApiMetadata(
            ConnectApi.CalloutStatus.Enabled,
            ConnectApi.CredentialAuthenticationStatus.NotConfigured
        );
        gateway.eaip.tokenUrl = 'https://wrong.example.invalid/services/oauth2/token';
        SecurityToolingPreflightService.SetupReadinessResult result = inspectConnectApiMetadata(
            gateway
        );
        System.assertEquals('Problem', result.endpointStatus);
        System.assertNotEquals(null, result.eaipStatusMessage);
        gateway.failEaip = true;
        result = inspectConnectApiMetadata(gateway);
        System.assertEquals('Not inspected', result.endpointStatus);
        System.assert(result.eaipStatusMessage.contains('could not read'));
        System.assertEquals('Enabled', result.calloutEnableStatus);
        System.assertEquals(
            'Action required',
            result.oauthAuthenticationStatus
        );
        gateway.failEaip = false;
        gateway.eaip = null;
        result = inspectConnectApiMetadata(gateway);
        System.assertEquals('Problem', result.endpointStatus);
        System.assert(result.eaipStatusMessage.contains('missing'));
    }

    private static SecurityToolingPreflightService.SetupReadinessResult assertPassiveState(
        SecurityToolingPreflightService.SetupMetadataSnapshot metadata,
        String expectedState
    ) {
        SecurityToolingPreflightService.setupMetadataGateway = new ReadinessMetadataGateway(
            metadata
        );
        SecurityToolingPreflightService.SetupReadinessResult result = SecurityToolingPreflightService.getSetupReadiness(
            true,
            true
        );
        System.assertEquals(expectedState, result.state);
        System.assertEquals(false, result.verificationAttempted);
        System.assertEquals(false, result.verificationRetryAvailable);
        assertSafeReadinessResult(result);
        return result;
    }

    private static SecurityToolingPreflightService.SetupMetadataSnapshot buildMetadata(
        Boolean namedCredentialPresent,
        Boolean externalCredentialPresent,
        Boolean endpointMatchesCurrentOrg
    ) {
        SecurityToolingPreflightService.SetupMetadataSnapshot metadata = new SecurityToolingPreflightService.SetupMetadataSnapshot();
        metadata.namedCredentialPresent = namedCredentialPresent;
        metadata.externalCredentialPresent = externalCredentialPresent;
        metadata.endpointMatchesCurrentOrg = endpointMatchesCurrentOrg;
        metadata.namedCredentialEndpointMatchesCurrentOrg = endpointMatchesCurrentOrg;
        metadata.eaipEndpointsMatchCurrentOrg = endpointMatchesCurrentOrg;
        metadata.endpointUsesPackagedPlaceholder = endpointMatchesCurrentOrg ==
            null
            ? null
            : namedCredentialPresent == true &&
              externalCredentialPresent == true &&
              endpointMatchesCurrentOrg == false;
        return metadata;
    }

    private static SecurityToolingPreflightService.SetupMetadataSnapshot copyMetadata(
        SecurityToolingPreflightService.SetupMetadataSnapshot source
    ) {
        if (source == null) {
            return null;
        }

        SecurityToolingPreflightService.SetupMetadataSnapshot copy = new SecurityToolingPreflightService.SetupMetadataSnapshot();
        copy.namedCredentialPresent = source.namedCredentialPresent;
        copy.externalCredentialPresent = source.externalCredentialPresent;
        copy.endpointMatchesCurrentOrg = source.endpointMatchesCurrentOrg;
        copy.namedCredentialEndpointMatchesCurrentOrg = source.namedCredentialEndpointMatchesCurrentOrg;
        copy.eaipEndpointsMatchCurrentOrg = source.eaipEndpointsMatchCurrentOrg;
        copy.endpointUsesPackagedPlaceholder = source.endpointUsesPackagedPlaceholder;
        copy.calloutsEnabled = source.calloutsEnabled;
        copy.oauthConnectionVerified = source.oauthConnectionVerified;
        return copy;
    }

    private static SecurityToolingPreflightService.PreflightResult buildPreflight(
        Boolean available,
        String classification,
        Integer statusCode,
        Boolean unauthorised
    ) {
        String errorCategory = 'CalloutFailure';
        if (available == true) {
            errorCategory = 'Ready';
        } else if (
            classification ==
            SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING ||
            classification ==
            SecurityToolingPreflightService.CLASSIFICATION_CALLOUT_DISABLED
        ) {
            errorCategory = 'SetupMissing';
        } else if (
            classification ==
            SecurityToolingPreflightService.CLASSIFICATION_PRINCIPAL_UNAUTHENTICATED
        ) {
            errorCategory = 'AuthorisationMissing';
        } else if (
            classification ==
            SecurityToolingPreflightService.CLASSIFICATION_FORBIDDEN_OR_INSUFFICIENT_ACCESS
        ) {
            errorCategory = 'InsufficientAccess';
        }
        return buildPreflight(
            available,
            classification,
            statusCode,
            unauthorised,
            errorCategory
        );
    }

    private static SecurityToolingPreflightService.PreflightResult buildPreflight(
        Boolean available,
        String classification,
        Integer statusCode,
        Boolean unauthorised,
        String errorCategory
    ) {
        SecurityToolingPreflightService.PreflightResult result = new SecurityToolingPreflightService.PreflightResult();
        result.available = available;
        result.unavailable = available != true;
        result.setupMissing =
            classification ==
            SecurityToolingPreflightService.CLASSIFICATION_NAMED_CREDENTIAL_MISSING;
        result.unauthorised = unauthorised;
        result.classification = classification;
        result.errorCategory = errorCategory;
        result.safeMessage = available == true
            ? 'Tooling connection verified.'
            : 'Tooling connection unavailable.';
        result.httpStatusCode = statusCode;
        result.namedCredentialDeveloperName = 'Security_Observatory_Self';
        return result;
    }

    private static void assertSafeReadinessResult(
        SecurityToolingPreflightService.SetupReadinessResult result
    ) {
        String serialised = JSON.serialize(result);
        System.assertEquals(false, serialised.contains('https://'));
        System.assertEquals(false, serialised.contains('00D'));
        System.assertEquals(
            false,
            serialised.toLowerCase().contains('authorization')
        );
        System.assertEquals(false, serialised.toLowerCase().contains('token'));
        System.assertEquals(false, serialised.toLowerCase().contains('secret'));
    }

    private static void insertRetainedToolingStatus(
        Security_Scan__c scan,
        String status,
        Datetime observedAt
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c = 'tooling-status:' + status + ':' + scan.Id;
        detail.Section__c = 'Tooling API Setup';
        detail.MetricKey__c = 'tooling_api.self_callout.status';
        detail.DetailType__c = 'Tooling API Setup Status';
        detail.Status__c = status;
        detail.ApiType__c = status;
        detail.Platform__c = status == 'Available'
            ? 'source_available'
            : 'dependency_unavailable';
        detail.Evidence__c = 'Sanitised retained Tooling status.';
        detail.Recommendation__c = 'Review setup.';
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = observedAt;
        detail.RetainUntil__c = Date.today().addDays(365);
        detail.Source_Org__c = scan.Source_Org__c;
        Database.insert(detail, AccessLevel.USER_MODE);
    }

    private class EndpointPreparationGatewayStub extends SecurityToolingPreflightService.EndpointPreparationGateway {
        private ConnectApi.ExternalAuthIdentityProvider eaip;
        private ConnectApi.NamedCredential namedCredential;
        Integer eaipReadCount = 0;
        Integer namedCredentialReadCount = 0;
        Integer eaipUpdateCount = 0;
        Integer namedCredentialUpdateCount = 0;

        EndpointPreparationGatewayStub(
            ConnectApi.ExternalAuthIdentityProvider eaip,
            ConnectApi.NamedCredential namedCredential
        ) {
            this.eaip = eaip;
            this.namedCredential = namedCredential;
        }

        protected override ConnectApi.ExternalAuthIdentityProvider getEaip() {
            eaipReadCount++;
            return eaip;
        }

        protected override ConnectApi.NamedCredential getNamedCredential() {
            namedCredentialReadCount++;
            return namedCredential;
        }

        protected override void updateEaip(
            ConnectApi.ExternalAuthIdentityProviderInput input
        ) {
            eaipUpdateCount++;
        }

        protected override void updateNamedCredential(
            ConnectApi.NamedCredentialInput input
        ) {
            namedCredentialUpdateCount++;
        }
    }

    private class ReadinessMetadataGateway extends SecurityToolingPreflightService.SetupMetadataGateway {
        private SecurityToolingPreflightService.SetupMetadataSnapshot metadata;

        ReadinessMetadataGateway(
            SecurityToolingPreflightService.SetupMetadataSnapshot metadata
        ) {
            this.metadata = metadata;
        }

        protected override SecurityToolingPreflightService.SetupMetadataSnapshot inspectCurrentUserSetup() {
            return copyMetadata(metadata);
        }
    }

    private class ThrowingMetadataGateway extends SecurityToolingPreflightService.SetupMetadataGateway {
        protected override SecurityToolingPreflightService.SetupMetadataSnapshot inspectCurrentUserSetup() {
            throw new MetadataInspectionException(
                'Setup metadata inspection is unavailable to this user.'
            );
        }
    }

    private class MetadataInspectionException extends Exception {
    }

    private class PreflightMock implements HttpCalloutMock {
        private Integer statusCode;
        private String body;

        PreflightMock(Integer statusCode, String body) {
            this.statusCode = statusCode;
            this.body = body;
        }

        public HttpResponse respond(HttpRequest request) {
            recordedEndpoints.add(request.getEndpoint());
            System.assertEquals('GET', request.getMethod());
            System.assert(
                request.getEndpoint()
                    .startsWith(
                        SecuritySelfCalloutEndpoint.calloutPrefix() +
                        TOOLING_QUERY_REQUEST_PATH
                    ),
                'Preflight should use the resolved self-callout Named Credential endpoint.'
            );
            System.assertEquals(
                false,
                request.getEndpoint().contains('+'),
                'Tooling API query spaces should be encoded as %20.'
            );

            HttpResponse response = new HttpResponse();
            response.setHeader('Content-Type', 'application/json');
            response.setStatusCode(statusCode);
            response.setBody(body);
            return response;
        }
    }

    private static User createUnpermittedUser(String aliasSeed) {
        List<Profile> profiles = [
            SELECT Id
            FROM Profile
            WHERE Name = 'Standard User'
            LIMIT 1
        ];
        Id profileId = profiles.isEmpty()
            ? [SELECT Id FROM Profile WHERE UserType = 'Standard' LIMIT 1].Id
            : profiles[0].Id;
        String uniqueToken = String.valueOf(
            Math.abs(Crypto.getRandomInteger())
        );
        String aliasValue = (aliasSeed + uniqueToken).left(8);
        User userRecord = new User(
            Alias = aliasValue,
            Email = aliasValue + '+' + uniqueToken + '@example.test',
            EmailEncodingKey = 'UTF-8',
            LastName = 'Unpermitted ' + uniqueToken,
            LanguageLocaleKey = 'en_US',
            LocaleSidKey = 'en_GB',
            ProfileId = profileId,
            TimeZoneSidKey = 'Europe/London',
            Username = aliasValue + '.' + uniqueToken + '@example.test'
        );
        Database.insert(userRecord, AccessLevel.SYSTEM_MODE);
        return userRecord;
    }

    private class ThrowingPreflightMock implements HttpCalloutMock {
        private String message;

        ThrowingPreflightMock(String message) {
            this.message = message;
        }

        public HttpResponse respond(HttpRequest request) {
            throw new CalloutException(message);
        }
    }

    private static void assertNoRawSensitiveValues(String value) {
        String textValue = String.valueOf(value);
        System.assertEquals(false, textValue.contains('abc123'));
        System.assertEquals(false, textValue.contains(rawSessionIdentifier()));
        System.assertEquals(false, textValue.contains('super-secret-value'));
        System.assertEquals(false, textValue.contains('raw-certificate-body'));
        System.assertEquals(false, textValue.contains('raw-private-key'));
        System.assertEquals(
            false,
            textValue.contains(SecurityIpTestInputs.IPV4)
        );
        System.assertEquals(
            false,
            textValue.contains(SecurityIpTestInputs.IPV6)
        );
        System.assertEquals(
            false,
            textValue.contains('raw Tooling API response')
        );
        System.assertEquals(false, textValue.contains('authorization: Bearer'));
    }

    private static String rawSessionIdentifier() {
        return 'SAFE_SESSION_IDENTIFIER_SAMPLE';
    }
}
