@IsTest
private class SecurityNativeCapabilityRegisterTest {
    private static final Set<String> REQUIRED_KEYS = new Set<String>{
        'health_check',
        'setup_audit_trail',
        'connected_apps',
        'oauth_usage',
        'named_credentials',
        'external_credentials',
        'certificates'
    };

    private static final Set<String> ALLOWED_COVERAGE_TYPES = new Set<String>{
        'Salesforce Native Capability',
        'Observatory-added Visibility',
        'SBS-aligned Evidence',
        'Extended Check',
        'Manual Verification'
    };

    private static final Set<String> ALLOWED_POSTURE_STATES = new Set<String>{
        'Available',
        'Partial',
        'Not Enabled',
        'Not Licensed',
        'Unavailable',
        'Unsupported',
        'Not Determined',
        'Not Evaluated'
    };

    private static final Set<String> ALLOWED_SBS_ALIGNMENT_TYPES = new Set<String>{
        'SBS-aligned Evidence',
        'Partial Evidence',
        'Manual Required',
        'Not Covered',
        'Extended Check',
        'Not Evaluated'
    };

    @IsTest
    static void providerReturnsRequiredRowsWithoutOrgData() {
        Integer startingQueries = Limits.getQueries();
        Integer startingDml = Limits.getDmlStatements();

        List<SecurityNativeCapabilityRegisterService.CapabilityRow> rows = SecurityNativeCapabilityRegisterService.getCapabilities();

        System.assert(
            rows.size() >= REQUIRED_KEYS.size(),
            'Provider should return the seven required rows.'
        );
        System.assertEquals(
            startingQueries,
            Limits.getQueries(),
            'Provider should not query org data.'
        );
        System.assertEquals(
            startingDml,
            Limits.getDmlStatements(),
            'Provider should not write org data.'
        );

        Set<String> seenKeys = new Set<String>();
        for (SecurityNativeCapabilityRegisterService.CapabilityRow row : rows) {
            System.assertEquals(
                false,
                seenKeys.contains(row.capabilityKey),
                'Capability keys should be unique.'
            );
            seenKeys.add(row.capabilityKey);
        }

        for (String requiredKey : REQUIRED_KEYS) {
            System.assert(
                seenKeys.contains(requiredKey),
                'Provider should include required key ' + requiredKey + '.'
            );
        }
    }

    @IsTest
    static void rowsUseRequiredFieldsAndVocabularies() {
        for (
            SecurityNativeCapabilityRegisterService.CapabilityRow row : SecurityNativeCapabilityRegisterService.getCapabilities()
        ) {
            System.assertEquals(false, String.isBlank(row.capabilityKey));
            System.assertEquals(false, String.isBlank(row.capabilityLabel));
            System.assertEquals(false, String.isBlank(row.nativeSource));
            System.assertEquals(false, String.isBlank(row.observatoryValue));
            System.assertEquals(false, String.isBlank(row.evidenceSource));
            System.assertEquals(false, String.isBlank(row.coverageType));
            System.assertEquals(false, String.isBlank(row.postureState));
            System.assertEquals(false, String.isBlank(row.verificationPath));
            System.assertEquals(false, String.isBlank(row.limitation));
            System.assertEquals(false, String.isBlank(row.scannerFamilyKey));
            System.assertEquals(false, String.isBlank(row.sbsAlignmentType));

            System.assert(
                ALLOWED_COVERAGE_TYPES.contains(row.coverageType),
                'Coverage type should use the approved vocabulary.'
            );
            System.assert(
                ALLOWED_POSTURE_STATES.contains(row.postureState),
                'Posture state should use the approved vocabulary.'
            );
            System.assert(
                ALLOWED_SBS_ALIGNMENT_TYPES.contains(row.sbsAlignmentType),
                'SBS alignment should use the approved vocabulary.'
            );

            if (
                row.coverageType ==
                SecurityNativeCapabilityRegisterService.COVERAGE_TYPE_EXTENDED_CHECK ||
                row.sbsAlignmentType ==
                SecurityNativeCapabilityRegisterService.SBS_ALIGNMENT_EXTENDED_CHECK
            ) {
                System.assertEquals(
                    false,
                    String.isBlank(row.extendedCheckReason),
                    'Extended Check rows should include a reason.'
                );
                System.assertNotEquals(
                    'Not applicable',
                    row.extendedCheckReason,
                    'Extended Check rows should not use the fallback reason.'
                );
            }
        }
    }

    @IsTest
    static void registerTextDoesNotContainForbiddenWording() {
        String flattened = flattenRows(
            SecurityNativeCapabilityRegisterService.getCapabilities()
        );

        for (
            String forbiddenFragment : new List<String>{
                'compli' + 'ance score',
                'pa' + 'ss',
                'cl' + 'ean',
                'certifi' + 'ed',
                'certifi' + 'cation',
                'release ' + 'gate',
                'remedi' + 'ation',
                'enforce' + 'ment',
                'to' + 'ken',
                'se' + 'cret',
                'session ' + 'id',
                'certificate ' + 'body',
                'private ' + 'key',
                'raw ' + 'api',
                'stack ' + 'trace'
            }
        ) {
            System.assertEquals(
                false,
                flattened.contains(forbiddenFragment.toLowerCase()),
                'Register output should not include forbidden wording.'
            );
        }
    }

    @IsTest
    static void providerReturnsFreshRows() {
        List<SecurityNativeCapabilityRegisterService.CapabilityRow> firstRows = SecurityNativeCapabilityRegisterService.getCapabilities();
        firstRows[0].capabilityLabel = 'Mutated label';

        List<SecurityNativeCapabilityRegisterService.CapabilityRow> secondRows = SecurityNativeCapabilityRegisterService.getCapabilities();

        System.assertNotEquals(
            'Mutated label',
            secondRows[0].capabilityLabel,
            'Provider should return fresh DTO rows for each call.'
        );
    }

    private static String flattenRows(
        List<SecurityNativeCapabilityRegisterService.CapabilityRow> rows
    ) {
        List<String> values = new List<String>();
        for (SecurityNativeCapabilityRegisterService.CapabilityRow row : rows) {
            values.add(row.capabilityKey);
            values.add(row.capabilityLabel);
            values.add(row.nativeSource);
            values.add(row.observatoryValue);
            values.add(row.evidenceSource);
            values.add(row.coverageType);
            values.add(row.postureState);
            values.add(row.verificationPath);
            values.add(row.limitation);
            values.add(row.sbsAlignmentType);
            values.add(row.extendedCheckReason);
        }

        List<String> nonNullValues = new List<String>();
        for (String value : values) {
            if (value != null) {
                nonNullValues.add(value);
            }
        }

        return String.join(nonNullValues, '|').toLowerCase();
    }
}
