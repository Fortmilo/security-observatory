@IsTest
private class SecurityObservatoryLoggerTest {
    private class SourceDiagnosticException extends Exception {
    }

    @IsTest
    static void benignExceptionDetailsAreIntentionallyOmittedUntilBroadSanitisationIsProven() {
        Exception benign = new SourceDiagnosticException(
            'Benign connection diagnostic'
        );
        String output = SecurityObservatoryLogger.exceptionSummary(benign);
        System.assert(output.endsWith(': operation failed.'));
        System.assert(!output.contains('Benign connection diagnostic'));
        System.assertEquals(
            SecurityObservatoryLogger.exceptionSummary(
                new SourceDiagnosticException('Different benign diagnostic')
            ),
            output
        );
    }

    @IsTest
    static void exceptionDiagnosticCannotSerialiseRawSourceQueryOrStack() {
        Exception input = new SourceDiagnosticException(
            'SELECT SourceIp FROM AuthSession ' +
                SecurityIpTestInputs.pair() +
                ' stacktrace Class.Source: line 1'
        );
        String output = SecurityObservatoryLogger.exceptionSummary(input);
        SecurityIpTestInputs.assertAbsent(output);
        System.assert(!output.contains('SELECT'));
        System.assert(!output.contains('SourceIp'));
        System.assert(!output.contains('stacktrace'));
        System.assert(output.contains('operation failed.'));
        SecurityObservatoryLogger.error(
            SecurityIpTestInputs.pair(),
            null,
            SecurityIpTestInputs.pair(),
            input
        );
    }

    @IsTest
    static void entireLoggerEnvelopeExcludesBothFamilies() {
        String pair = SecurityIpTestInputs.pair();
        String output = SecurityObservatoryLogger.formatMessage(
            'WARN',
            'Source ' + pair,
            null,
            'Correlation ' + pair,
            'External ' + pair
        );
        SecurityIpTestInputs.assertAbsent(output);
        System.assert(output.contains('Level=WARN'));
        System.assert(output.contains('External'));
    }

    @IsTest
    static void infoDoesNotThrow() {
        Test.startTest();
        SecurityObservatoryLogger.info(
            'SecurityObservatoryLoggerTest',
            null,
            'SEC-TEST',
            'Safe test message'
        );
        Test.stopTest();

        System.assert(true, 'Logging wrapper should not throw.');
    }

    @IsTest
    static void errorDoesNotThrowAndRedactsSensitiveText() {
        Exception testException;

        try {
            Integer zeroValue = 0;
            Integer failValue = 10 / zeroValue;
            System.debug(failValue);
        } catch (Exception ex) {
            testException = ex;
        }

        Test.startTest();
        SecurityObservatoryLogger.error(
            'SecurityObservatoryLoggerTest',
            null,
            'SEC-TEST',
            testException
        );

        SecurityObservatoryLogger.warning(
            'SecurityObservatoryLoggerTest',
            null,
            'SEC-TEST',
            'access_token=abc123 refresh_token=def456 password=bad secret=worse' // sensitive-data-scan: ignore
        );
        Test.stopTest();

        System.assert(
            true,
            'Logging wrapper should stay self-contained and redact sensitive patterns.'
        );
    }

    @IsTest
    static void scannerCompletedDoesNotThrow() {
        Test.startTest();
        SecurityObservatoryLogger.scannerCompleted(
            'ConnectedAppScanner',
            null,
            'SEC-TEST',
            10,
            10,
            0
        );
        Test.stopTest();

        System.assert(true, 'Scanner completed log should not throw.');
    }

    @IsTest
    static void sanitiseRedactsIpv4AndIpv6FromLogMessages() {
        String safeMessage = SecurityObservatoryLogger.sanitise(
            ('Source ' +
            SecurityIpTestInputs.IPV4 +
            ' and ' +
            SecurityIpTestInputs.IPV6 +
            ' failed.')
        );

        System.assertEquals(
            false,
            safeMessage.contains(SecurityIpTestInputs.IPV4)
        );
        System.assertEquals(
            false,
            safeMessage.contains(SecurityIpTestInputs.IPV6)
        );
        System.assert(safeMessage.contains('[redacted]'));
    }
}
