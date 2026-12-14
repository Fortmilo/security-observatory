public inherited sharing class SecurityObservatoryLogger {
    private static final Integer MAX_MESSAGE_LENGTH = 3000;

    public static void info(
        String source,
        Id scanId,
        String correlationId,
        String message
    ) {
        write('INFO', source, scanId, correlationId, message);
    }

    public static void warning(
        String source,
        Id scanId,
        String correlationId,
        String message
    ) {
        write('WARN', source, scanId, correlationId, message);
    }

    public static void error(
        String source,
        Id scanId,
        String correlationId,
        Exception exceptionValue
    ) {
        String safeMessage = exceptionSummary(exceptionValue);

        write('ERROR', source, scanId, correlationId, safeMessage);
    }

    @TestVisible
    private static String exceptionSummary(Exception exceptionValue) {
        // Exception messages can contain raw SOQL, source records or stack text.
        // Keep only the platform type; source and correlation remain separately sanitised.
        return exceptionValue == null
            ? 'Unknown exception'
            : exceptionValue.getTypeName() + ': operation failed.';
    }

    public static void scannerCompleted(
        String scannerName,
        Id scanId,
        String correlationId,
        Integer recordsProcessed,
        Integer recordsCreated,
        Integer findingsCreated
    ) {
        String message =
            'Scanner completed. ' +
            'Scanner=' +
            safe(scannerName) +
            '; RecordsProcessed=' +
            String.valueOf(recordsProcessed) +
            '; RecordsCreated=' +
            String.valueOf(recordsCreated) +
            '; FindingsCreated=' +
            String.valueOf(findingsCreated);

        write('INFO', scannerName, scanId, correlationId, message);
    }

    private static void write(
        String level,
        String source,
        Id scanId,
        String correlationId,
        String message
    ) {
        try {
            String safeMessage = formatMessage(
                level,
                source,
                scanId,
                correlationId,
                message
            );

            System.debug(
                resolveLoggingLevel(level),
                safeMessage.left(MAX_MESSAGE_LENGTH)
            );
        } catch (Exception ignoredException) {
            System.debug(
                LoggingLevel.WARN,
                'SecurityObservatoryLogger failed without blocking execution.'
            );
        }
    }

    @TestVisible
    private static String formatMessage(
        String level,
        String source,
        Id scanId,
        String correlationId,
        String message
    ) {
        return '[SecurityObservatory]' +
            ' Level=' +
            safe(level) +
            '; Source=' +
            sanitise(source) +
            '; ScanId=' +
            String.valueOf(scanId) +
            '; CorrelationId=' +
            sanitise(correlationId) +
            '; Message=' +
            sanitise(message);
    }

    private static LoggingLevel resolveLoggingLevel(String level) {
        if ('ERROR'.equalsIgnoreCase(level)) {
            return LoggingLevel.ERROR;
        }

        if ('WARN'.equalsIgnoreCase(level)) {
            return LoggingLevel.WARN;
        }

        return LoggingLevel.INFO;
    }

    @TestVisible
    private static String sanitise(String value) {
        String output = safe(value);

        output = output.replaceAll(
            '(?i)access_token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED ACCESS TOKEN]'
        );
        output = output.replaceAll(
            '(?i)refresh_token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED REFRESH TOKEN]'
        );
        output = output.replaceAll(
            '(?i)sessionid\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED SESSION IDENTIFIER]'
        );
        output = output.replaceAll(
            '(?i)authorization\\s*[:=]\\s*bearer\\s+[^\\s,;]+',
            'authorization=[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)password\\s*[:=]\\s*[^\\s,;]+',
            'password=[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)secret\\s*[:=]\\s*[^\\s,;]+',
            'secret=[REDACTED]'
        );

        return SecurityIpAddressSanitizer.redact(output);
    }

    private static String safe(String value) {
        return String.isBlank(value) ? 'n/a' : value;
    }
}
