@IsTest
private class SecuritySbsXmlParserServiceTest {
    @IsTest
    static void validFixtureParsesExpectedDtoRows() {
        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            validFixtureXml()
        );

        System.assertEquals(
            'Local Synthetic SBS Fixture v1',
            registry.versionLabel
        );
        System.assertEquals(
            'Security Observatory synthetic XML contract fixture',
            registry.sourceLabel
        );
        System.assertEquals(7, registry.controlCount);
        System.assertEquals(7, registry.controls.size());
        System.assertEquals('SBS-SYN-001', registry.controls[0].controlKey);
        System.assertEquals(
            'Synthetic control: review interactive MFA settings',
            registry.controls[0].controlTitle
        );
        System.assertEquals('Identity', registry.controls[0].domainLabel);
        System.assertEquals(
            'Authentication',
            registry.controls[0].categoryLabel
        );
        System.assertEquals(
            SecuritySbsXmlParserService.COVERAGE_STATUS_AUTOMATED,
            registry.controls[0].coverageStatus
        );
        System.assertEquals(
            'health_check',
            registry.controls[0].scannerFamilyKey
        );
        System.assertEquals(10, registry.controls[0].displayOrder);
        assertNoUnsafeOutput(registry);
    }

    @IsTest
    static void officialNamespacedXmlParsesExpectedDtoRows() {
        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            validOfficialXml(true, 2)
        );

        System.assertEquals('v0.4.0', registry.versionLabel);
        System.assertEquals('Official SBS XML release', registry.sourceLabel);
        System.assertEquals(2, registry.controlCount);
        System.assertEquals(2, registry.controls.size());
        System.assertEquals('SBS-ACS-001', registry.controls[0].controlKey);
        System.assertEquals(
            'Require MFA for interactive users',
            registry.controls[0].controlTitle
        );
        System.assertEquals('Access Control', registry.controls[0].domainLabel);
        System.assertEquals(
            'Access Control',
            registry.controls[0].categoryLabel
        );
        System.assertEquals(
            SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_EVALUATED,
            registry.controls[0].coverageStatus
        );
        System.assertEquals(null, registry.controls[0].scannerFamilyKey);
        System.assertEquals(1, registry.controls[0].displayOrder);
        assertNoUnsafeOutput(registry);
    }

    @IsTest
    static void officialXmlWithoutNamespaceParsesExpectedDtoRows() {
        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            validOfficialXml(false, 1)
        );

        System.assertEquals('v0.4.0', registry.versionLabel);
        System.assertEquals('Official SBS XML release', registry.sourceLabel);
        System.assertEquals(1, registry.controlCount);
        System.assertEquals('SBS-ACS-001', registry.controls[0].controlKey);
        System.assertEquals(
            SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_EVALUATED,
            registry.controls[0].coverageStatus
        );
        assertNoUnsafeOutput(registry);
    }

    @IsTest
    static void officialTitlesRetainBenignSecurityWordsExactly() {
        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            officialTitleFidelityXml()
        );

        System.assertEquals('v0.4.0', registry.versionLabel);
        System.assertEquals('Official SBS XML release', registry.sourceLabel);
        System.assertEquals(3, registry.controlCount);
        System.assertEquals(3, registry.controls.size());

        assertOfficialControl(
            registry.controls[0],
            'SBS-INT-003',
            'Inventory and Justification of Named Credentials',
            'Integrations',
            1
        );
        assertOfficialControl(
            registry.controls[1],
            'SBS-DEP-005',
            'Implement Secret Scanning for Salesforce Source Repositories',
            'Deployments',
            2
        );
        assertOfficialControl(
            registry.controls[2],
            'SBS-FILE-002',
            'Require Passwords on Public Content Links for Sensitive Content',
            'File Security',
            3
        );
        assertNoUnsafeOutput(registry);
    }

    @IsTest
    static void keyValueSecretValuesRemainRedacted() {
        String xml =
            '<sbsRegistryFixture>' +
            '<versionLabel>Secret redaction fixture</versionLabel>' +
            '<sourceLabel>Official label fidelity regression</sourceLabel>' +
            '<controls>' +
            buildControlXml(
                'SBS-SECRET-001',
                'Require Passwords ' + passwordColonAssignmentForTest(),
                'Secure Integrations ' + tokenEqualsAssignmentForTest(),
                'Named Credentials ' + clientSecretColonAssignmentForTest(),
                'Not Evaluated',
                'parser_validation',
                '1'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';

        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            xml
        );
        SecuritySbsXmlParserService.ParsedControl control = registry.controls[0];

        System.assertEquals(
            'Require Passwords [redacted]',
            control.controlTitle
        );
        System.assertEquals(
            'Secure Integrations [redacted]',
            control.domainLabel
        );
        System.assertEquals(
            'Named Credentials [redacted]',
            control.categoryLabel
        );

        String flattened = flatten(registry).toLowerCase();
        for (String sensitiveValue : representativeSecretValuesForTest()) {
            System.assertEquals(
                false,
                flattened.contains(sensitiveValue),
                'Parser DTO should not expose a key:value secret value.'
            );
        }
    }

    @IsTest
    static void officialV040XmlWith45ControlsParsesExpectedSummary() {
        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            validOfficialXml(true, 45)
        );

        System.assertEquals('v0.4.0', registry.versionLabel);
        System.assertEquals('Official SBS XML release', registry.sourceLabel);
        System.assertEquals(45, registry.controlCount);
        System.assertEquals(45, registry.controls.size());
        System.assertEquals('SBS-ACS-001', registry.controls[0].controlKey);
        System.assertEquals(
            'Require MFA for interactive users',
            registry.controls[0].controlTitle
        );
        System.assertEquals(
            'Access Control',
            registry.controls[0].categoryLabel
        );
        assertNoUnsafeOutput(registry);
    }

    @IsTest
    static void missingOfficialMetadataVersionIsRejected() {
        assertRejected(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                null,
                '0.4.0',
                1,
                '1',
                false,
                false
            ),
            'Missing official metadata version'
        );
    }

    @IsTest
    static void missingOfficialRootVersionIsRejected() {
        assertRejected(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                '0.4.0',
                null,
                1,
                '1',
                false,
                false
            ),
            'Missing official root version'
        );
    }

    @IsTest
    static void mismatchedOfficialVersionsAreRejected() {
        assertRejected(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                '0.4.0',
                '0.5.0',
                1,
                '1',
                false,
                false
            ),
            'version values do not match'
        );
    }

    @IsTest
    static void matchingFutureOfficialVersionsParseForLoaderRejection() {
        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                '0.5.0',
                '0.5.0',
                1,
                '1',
                false,
                false
            )
        );

        System.assertEquals('v0.5.0', registry.versionLabel);
        System.assertEquals(1, registry.controlCount);
    }

    @IsTest
    static void syntheticFixtureContractRemainsAccepted() {
        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            validFixtureXml()
        );

        System.assertEquals(
            'Local Synthetic SBS Fixture v1',
            registry.versionLabel
        );
        System.assertEquals(7, registry.controlCount);
    }

    @IsTest
    static void blankXmlIsRejected() {
        assertRejected('   ', 'required');
    }

    @IsTest
    static void oversizedXmlIsRejected() {
        assertRejected(buildOversizedXml(), 'maximum supported size');
        assertRejected(
            buildOversizedXml(),
            SecuritySbsXmlParserService.MAX_INPUT_SIZE_LABEL
        );
    }

    @IsTest
    static void xmlAround150KbIsAccepted() {
        String xml = largeValidFixtureXml(350, 260);

        System.assert(xml.length() >= 150 * 1024);
        System.assert(
            xml.length() < SecuritySbsXmlParserService.MAX_INPUT_CHARACTERS
        );

        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            xml
        );

        System.assertEquals(
            'Local Synthetic Large SBS Fixture v1',
            registry.versionLabel
        );
        System.assertEquals(350, registry.controlCount);
        System.assertEquals(350, registry.controls.size());
        assertNoUnsafeOutput(registry);
    }

    @IsTest
    static void malformedXmlIsRejectedWithSafeError() {
        try {
            SecuritySbsXmlParserService.parse(
                '<sbsRegistryFixture><versionLabel>Broken'
            );
            System.assert(false, 'Malformed XML should be rejected.');
        } catch (SecuritySbsXmlParserService.ParserValidationException expected) {
            System.assert(
                expected.getMessage().contains('malformed') ||
                expected.getMessage().contains('unsupported')
            );
            assertSafeError(expected.getMessage());
        }
    }

    @IsTest
    static void malformedOfficialXmlIsRejectedWithSafeError() {
        try {
            SecuritySbsXmlParserService.parse(
                '<sbs_benchmark xmlns="https://securitybenchmark.dev/sbs/v1"><metadata><version>0.4.0</version>'
            );
            System.assert(false, 'Malformed official XML should be rejected.');
        } catch (SecuritySbsXmlParserService.ParserValidationException expected) {
            System.assert(
                expected.getMessage().contains('malformed') ||
                expected.getMessage().contains('unsupported')
            );
            assertSafeError(expected.getMessage());
        }
    }

    @IsTest
    static void unsupportedRootIsRejectedSafely() {
        assertRejected(
            '<unsupported_sbs><metadata></metadata></unsupported_sbs>',
            'Unsupported SBS XML structure'
        );
    }

    @IsTest
    static void doctypeAndEntityInputAreRejected() {
        assertRejected(
            '<!DOCTYPE sbsRegistryFixture [<!ENTITY unsafe "value">]>' +
            '<sbsRegistryFixture></sbsRegistryFixture>',
            'unsupported declaration'
        );
        assertRejected(
            '<sbsRegistryFixture><!ENTITY unsafe "value"></sbsRegistryFixture>',
            'unsupported declaration'
        );
    }

    @IsTest
    static void unknownCoverageMapsToNotEvaluated() {
        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            validFixtureXml()
        );

        System.assertEquals(
            SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_EVALUATED,
            registry.controls[6].coverageStatus
        );
    }

    @IsTest
    static void duplicateControlKeyIsRejected() {
        String xml =
            '<sbsRegistryFixture>' +
            '<versionLabel>Version</versionLabel>' +
            '<sourceLabel>Source</sourceLabel>' +
            '<controls>' +
            buildControlXml(
                'DUPLICATE-001',
                'First duplicate',
                'Domain',
                'Category',
                'Automated',
                'scanner',
                '1'
            ) +
            buildControlXml(
                'DUPLICATE-001',
                'Second duplicate',
                'Domain',
                'Category',
                'Automated',
                'scanner',
                '2'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';

        assertRejected(xml, 'Duplicate control key');
    }

    @IsTest
    static void duplicateOfficialControlIdIsRejected() {
        assertRejected(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                '0.4.0',
                '0.4.0',
                2,
                '2',
                true,
                false
            ),
            'Duplicate control id'
        );
    }

    @IsTest
    static void missingOfficialControlIdIsRejected() {
        assertRejected(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                '0.4.0',
                '0.4.0',
                1,
                '1',
                false,
                true
            ),
            'Control id is required'
        );
    }

    @IsTest
    static void missingVersionLabelIsRejected() {
        String xml =
            '<sbsRegistryFixture>' +
            '<sourceLabel>Source</sourceLabel>' +
            '<controls>' +
            buildControlXml(
                'SBS-001',
                'Title',
                'Domain',
                'Category',
                'Automated',
                'scanner',
                '1'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';

        assertRejected(xml, 'Missing version label');
    }

    @IsTest
    static void missingOfficialVersionLabelIsRejected() {
        assertRejectedExactly(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                null,
                null,
                1,
                '1',
                false,
                false
            ),
            'Missing official metadata version.'
        );
    }

    @IsTest
    static void officialControlCountMismatchIsRejected() {
        assertRejected(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                '0.4.0',
                '0.4.0',
                2,
                '45',
                false,
                false
            ),
            'Control count mismatch'
        );
    }

    @IsTest
    static void missingOfficialDeclaredTotalIsRejected() {
        assertRejected(
            buildOfficialXml(
                true,
                'sbs_benchmark',
                '0.4.0',
                '0.4.0',
                1,
                null,
                false,
                false
            ),
            'Declared control total is required'
        );
    }

    @IsTest
    static void blankControlKeyIsRejected() {
        String xml =
            '<sbsRegistryFixture>' +
            '<versionLabel>Version</versionLabel>' +
            '<sourceLabel>Source</sourceLabel>' +
            '<controls>' +
            buildControlXml(
                '   ',
                'Title',
                'Domain',
                'Category',
                'Automated',
                'scanner',
                '1'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';

        assertRejected(xml, 'Control key is required');
    }

    @IsTest
    static void unsafeStringContentIsNeutralised() {
        String xml =
            '<sbsRegistryFixture>' +
            '<versionLabel>Version ' +
            rawUrlForTest() +
            '</versionLabel>' +
            '<sourceLabel>Source ' +
            tokenAssignmentForTest() +
            '</sourceLabel>' +
            '<controls>' +
            buildControlXml(
                'SBS-001',
                'Title ' +
                    sessionAssignmentForTest() +
                    ' ' +
                    rawIpForTest() +
                    ' <xml> clean secure',
                'Domain ' + secretAssignmentForTest(),
                'Category -----BEGIN CERTIFICATE-----',
                'Automated',
                passwordAssignmentForTest(),
                '1'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';

        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            xml
        );

        assertNoUnsafeOutput(registry);
        System.assert(registry.versionLabel.contains('[redacted]'));
        System.assert(registry.sourceLabel.contains('[redacted]'));
        System.assert(registry.controls[0].controlTitle.contains('[redacted]'));
    }

    @IsTest
    static void lengthTruncationUsesTargetFieldLengths() {
        String xml =
            '<sbsRegistryFixture>' +
            '<versionLabel>' +
            repeatText('V', 100) +
            '</versionLabel>' +
            '<sourceLabel>' +
            repeatText('S', 140) +
            '</sourceLabel>' +
            '<controls>' +
            buildControlXml(
                repeatText('K', 140),
                repeatText('T', 280),
                repeatText('D', 140),
                repeatText('C', 140),
                'Automated',
                repeatText('F', 100),
                '1'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';

        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            xml
        );

        System.assertEquals(80, registry.versionLabel.length());
        System.assertEquals(120, registry.sourceLabel.length());
        System.assertEquals(120, registry.controls[0].controlKey.length());
        System.assertEquals(255, registry.controls[0].controlTitle.length());
        System.assertEquals(120, registry.controls[0].domainLabel.length());
        System.assertEquals(120, registry.controls[0].categoryLabel.length());
        System.assertEquals(80, registry.controls[0].scannerFamilyKey.length());
    }

    @IsTest
    static void unsafeDisplayOrderFallsBackToNull() {
        String xml =
            '<sbsRegistryFixture>' +
            '<versionLabel>Version</versionLabel>' +
            '<sourceLabel>Source</sourceLabel>' +
            '<controls>' +
            buildControlXml(
                'SBS-001',
                'Title',
                'Domain',
                'Category',
                'Automated',
                'scanner',
                'not-a-number'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';

        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            xml
        );

        System.assertEquals(null, registry.controls[0].displayOrder);
    }

    @IsTest
    static void tooManyControlsAreRejected() {
        List<String> controls = new List<String>();
        for (
            Integer index = 0;
            index <= SecuritySbsXmlParserService.MAX_CONTROL_COUNT;
            index++
        ) {
            controls.add(
                '<control><controlKey>SBS-' + index + '</controlKey></control>'
            );
        }

        String xml =
            '<sbsRegistryFixture>' +
            '<versionLabel>Version</versionLabel>' +
            '<sourceLabel>Source</sourceLabel>' +
            '<controls>' +
            String.join(controls, '') +
            '</controls>' +
            '</sbsRegistryFixture>';

        assertRejected(xml, 'too many controls');
    }

    @IsTest
    static void parserPerformsNoDml() {
        Integer dmlBefore = Limits.getDmlStatements();

        SecuritySbsXmlParserService.ParsedRegistry registry = SecuritySbsXmlParserService.parse(
            validFixtureXml()
        );

        System.assertEquals(7, registry.controlCount);
        System.assertEquals(dmlBefore, Limits.getDmlStatements());
    }

    private static String buildControlXml(
        String controlKey,
        String title,
        String domain,
        String category,
        String coverageStatus,
        String scannerFamilyKey,
        String displayOrder
    ) {
        return '<control>' +
            '<controlKey>' +
            escapeXml(controlKey) +
            '</controlKey>' +
            '<title>' +
            escapeXml(title) +
            '</title>' +
            '<domain>' +
            escapeXml(domain) +
            '</domain>' +
            '<category>' +
            escapeXml(category) +
            '</category>' +
            '<coverageStatus>' +
            escapeXml(coverageStatus) +
            '</coverageStatus>' +
            '<scannerFamilyKey>' +
            escapeXml(scannerFamilyKey) +
            '</scannerFamilyKey>' +
            '<displayOrder>' +
            escapeXml(displayOrder) +
            '</displayOrder>' +
            '</control>';
    }

    private static String validFixtureXml() {
        return '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbsRegistryFixture>' +
            '<versionLabel>Local Synthetic SBS Fixture v1</versionLabel>' +
            '<sourceLabel>Security Observatory synthetic XML contract fixture</sourceLabel>' +
            '<controls>' +
            buildControlXml(
                'SBS-SYN-001',
                'Synthetic control: review interactive MFA settings',
                'Identity',
                'Authentication',
                'Automated',
                'health_check',
                '10'
            ) +
            buildControlXml(
                'SBS-SYN-002',
                'Synthetic control: review privileged permission exposure',
                'Identity',
                'Privilege Review',
                'Partial Evidence',
                'permission_risk',
                '20'
            ) +
            buildControlXml(
                'SBS-SYN-003',
                'Synthetic control: review connected app ownership',
                'Integrations',
                'Connected Applications',
                'Manual Required',
                'connected_apps',
                '30'
            ) +
            buildControlXml(
                'SBS-SYN-004',
                'Synthetic control: review external access inventory',
                'External Access',
                'Exposure Review',
                'Not Covered',
                'site_exposure',
                '40'
            ) +
            buildControlXml(
                'SBS-SYN-005',
                'Synthetic control: review certificate inventory labels',
                'Platform Operations',
                'Certificate Inventory',
                'Extended Check',
                'certificates',
                '50'
            ) +
            buildControlXml(
                'SBS-SYN-006',
                'Synthetic control: review unmapped platform capability',
                'Platform Coverage',
                'Mapping Backlog',
                'Not Evaluated',
                'platform_inventory',
                '60'
            ) +
            buildControlXml(
                'SBS-SYN-007',
                'Synthetic control: exercise unknown coverage handling',
                'Parser Validation',
                'Negative Path',
                'Unknown Fixture Value',
                'parser_validation',
                '70'
            ) +
            '</controls>' +
            '</sbsRegistryFixture>';
    }

    private static String largeValidFixtureXml(
        Integer controlCount,
        Integer titleLength
    ) {
        List<String> controls = new List<String>();
        String largeTitle = repeatText('L', titleLength);
        for (Integer index = 0; index < controlCount; index++) {
            controls.add(
                buildControlXml(
                    'SBS-LARGE-' + String.valueOf(index),
                    largeTitle,
                    'Identity',
                    'Authentication',
                    'Automated',
                    'health_check',
                    String.valueOf(index + 1)
                )
            );
        }

        return '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbsRegistryFixture>' +
            '<versionLabel>Local Synthetic Large SBS Fixture v1</versionLabel>' +
            '<sourceLabel>Security Observatory synthetic large XML fixture</sourceLabel>' +
            '<controls>' +
            String.join(controls, '') +
            '</controls>' +
            '</sbsRegistryFixture>';
    }

    private static String validOfficialXml(
        Boolean includeNamespace,
        Integer controlCount
    ) {
        return buildOfficialXml(
            includeNamespace,
            'sbs_benchmark',
            '0.4.0',
            '0.4.0',
            controlCount,
            String.valueOf(controlCount),
            false,
            false
        );
    }

    private static String officialTitleFidelityXml() {
        return '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<sbs_benchmark xmlns="https://securitybenchmark.dev/sbs/v1" version="0.4.0">' +
            '<metadata><version>0.4.0</version><total_controls>3</total_controls></metadata>' +
            '<controls>' +
            officialCategoryXml(
                'Integrations',
                'SBS-INT-003',
                'Inventory and Justification of Named Credentials'
            ) +
            officialCategoryXml(
                'Deployments',
                'SBS-DEP-005',
                'Implement Secret Scanning for Salesforce Source Repositories'
            ) +
            officialCategoryXml(
                'File Security',
                'SBS-FILE-002',
                'Require Passwords on Public Content Links for Sensitive Content'
            ) +
            '</controls></sbs_benchmark>';
    }

    private static String officialCategoryXml(
        String categoryName,
        String controlId,
        String title
    ) {
        return '<category><name>' +
            escapeXml(categoryName) +
            '</name>' +
            officialControlXml(controlId, title) +
            '</category>';
    }

    private static String buildOfficialXml(
        Boolean includeNamespace,
        String rootName,
        String metadataVersion,
        String rootVersion,
        Integer controlCount,
        String totalControls,
        Boolean duplicateFirstControlId,
        Boolean omitFirstControlId
    ) {
        String namespaceAttribute = includeNamespace == true
            ? ' xmlns="https://securitybenchmark.dev/sbs/v1"'
            : '';
        String versionAttribute = String.isBlank(rootVersion)
            ? ''
            : ' version="' + escapeXml(rootVersion) + '"';

        String metadataXml = '<metadata>';
        if (metadataVersion != null) {
            metadataXml +=
                '<version>' +
                escapeXml(metadataVersion) +
                '</version>';
        }
        if (totalControls != null) {
            metadataXml +=
                '<total_controls>' +
                escapeXml(totalControls) +
                '</total_controls>';
        }
        metadataXml += '</metadata>';

        List<String> controls = new List<String>();
        for (Integer index = 1; index <= controlCount; index++) {
            String controlId = duplicateFirstControlId == true
                ? 'SBS-ACS-001'
                : 'SBS-ACS-' + formatThreeDigit(index);
            if (omitFirstControlId == true && index == 1) {
                controlId = null;
            }
            String title = index == 1
                ? 'Require MFA for interactive users'
                : 'Generated SBS control ' + String.valueOf(index);
            controls.add(officialControlXml(controlId, title));
        }

        return '<?xml version="1.0" encoding="UTF-8" ?>' +
            '<' +
            rootName +
            namespaceAttribute +
            versionAttribute +
            '>' +
            metadataXml +
            '<controls><category><name>Access Control</name>' +
            String.join(controls, '') +
            '</category></controls>' +
            '</' +
            rootName +
            '>';
    }

    private static String officialControlXml(String controlId, String title) {
        String idAttribute = controlId == null
            ? ''
            : ' id="' + escapeXml(controlId) + '"';
        return '<control' +
            idAttribute +
            '>' +
            '<title>' +
            escapeXml(title) +
            '</title>' +
            '<statement>Ignored statement ' +
            escapeXml(tokenAssignmentForTest()) +
            '</statement>' +
            '<description>Ignored description ' +
            escapeXml(rawUrlForTest()) +
            '</description>' +
            '<risk>Ignored risk detail</risk>' +
            '<audit_procedure>Ignored audit procedure</audit_procedure>' +
            '<remediation>Ignored remediation text</remediation>' +
            '<risk_level>Medium</risk_level>' +
            '<remediation_scope>Manual</remediation_scope>' +
            '<task>Ignored task</task>' +
            '<default_value>Ignored default value</default_value>' +
            '</control>';
    }

    private static String formatThreeDigit(Integer index) {
        String value = String.valueOf(index);
        while (value.length() < 3) {
            value = '0' + value;
        }
        return value;
    }

    private static String escapeXml(String value) {
        if (value == null) {
            return '';
        }

        return value.replace('&', '&amp;')
            .replace('<', '&lt;')
            .replace('>', '&gt;')
            .replace('"', '&quot;')
            .replace('\'', '&apos;');
    }

    private static void assertRejected(String xml, String expectedMessagePart) {
        try {
            SecuritySbsXmlParserService.parse(xml);
            System.assert(false, 'XML should have been rejected.');
        } catch (SecuritySbsXmlParserService.ParserValidationException expected) {
            System.assert(
                expected.getMessage().contains(expectedMessagePart),
                'Unexpected validation message: ' + expected.getMessage()
            );
            assertSafeError(expected.getMessage());
        }
    }

    private static void assertRejectedExactly(
        String xml,
        String expectedMessage
    ) {
        try {
            SecuritySbsXmlParserService.parse(xml);
            System.assert(false, 'XML should have been rejected.');
        } catch (SecuritySbsXmlParserService.ParserValidationException expected) {
            System.assertEquals(expectedMessage, expected.getMessage());
            assertSafeError(expected.getMessage());
        }
    }

    private static void assertSafeError(String message) {
        String lowerMessage = String.valueOf(message).toLowerCase();
        for (String forbidden : forbiddenFragments()) {
            System.assertEquals(
                false,
                lowerMessage.contains(forbidden),
                'Parser error should be sanitised.'
            );
        }
    }

    private static void assertNoUnsafeOutput(
        SecuritySbsXmlParserService.ParsedRegistry registry
    ) {
        String flattened = flatten(registry).toLowerCase();
        for (String forbidden : forbiddenFragments()) {
            System.assertEquals(
                false,
                flattened.contains(forbidden),
                'Parser DTO should not expose unsafe text: ' + forbidden
            );
        }
    }

    private static List<String> forbiddenFragments() {
        return new List<String>{
            '<xml',
            plainHttpSchemeForTest(),
            plainHttpsSchemeForTest(),
            rawIpForTest(),
            'placeholder',
            passwordSecretValueForTest(),
            tokenSecretValueForTest(),
            clientSecretValueForTest(),
            'begin certificate',
            'raw xml',
            'stacktrace'
        };
    }

    private static void assertOfficialControl(
        SecuritySbsXmlParserService.ParsedControl control,
        String expectedControlKey,
        String expectedTitle,
        String expectedCategory,
        Integer expectedDisplayOrder
    ) {
        System.assertEquals(expectedControlKey, control.controlKey);
        System.assertEquals(expectedTitle, control.controlTitle);
        System.assertEquals(expectedCategory, control.domainLabel);
        System.assertEquals(expectedCategory, control.categoryLabel);
        System.assertEquals(
            SecuritySbsXmlParserService.COVERAGE_STATUS_NOT_EVALUATED,
            control.coverageStatus
        );
        System.assertEquals(null, control.scannerFamilyKey);
        System.assertEquals(expectedDisplayOrder, control.displayOrder);
    }

    private static String flatten(
        SecuritySbsXmlParserService.ParsedRegistry registry
    ) {
        List<String> values = new List<String>{
            registry.versionLabel,
            registry.sourceLabel,
            String.valueOf(registry.controlCount)
        };

        for (
            SecuritySbsXmlParserService.ParsedControl control : registry.controls
        ) {
            values.add(control.controlKey);
            values.add(control.controlTitle);
            values.add(control.domainLabel);
            values.add(control.categoryLabel);
            values.add(control.coverageStatus);
            values.add(control.scannerFamilyKey);
            values.add(String.valueOf(control.displayOrder));
        }

        return String.join(values, '|');
    }

    private static String buildOversizedXml() {
        List<String> chunks = new List<String>();
        for (
            Integer index = 0;
            index <
            (SecuritySbsXmlParserService.MAX_INPUT_CHARACTERS / 100) + 2;
            index++
        ) {
            chunks.add(
                'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'
            );
        }
        return String.join(chunks, '');
    }

    private static String repeatText(String characterValue, Integer count) {
        List<String> values = new List<String>();
        for (Integer index = 0; index < count; index++) {
            values.add(characterValue);
        }
        return String.join(values, '');
    }

    private static String rawUrlForTest() {
        return 'https' + '://example.invalid/path';
    }

    private static String plainHttpSchemeForTest() {
        return 'http' + '://';
    }

    private static String plainHttpsSchemeForTest() {
        return 'https' + '://';
    }

    private static String rawIpForTest() {
        return '192' + '.0' + '.2' + '.10';
    }

    private static String tokenAssignmentForTest() {
        return 'access_' + 'token=' + 'placeholder';
    }

    private static String sessionAssignmentForTest() {
        return 'session' + 'Id=' + 'placeholder';
    }

    private static String secretAssignmentForTest() {
        return 'client_' + 'secret=' + 'placeholder';
    }

    private static String passwordAssignmentForTest() {
        return 'scanner_' + 'pass' + 'word=' + 'placeholder';
    }

    private static String passwordColonAssignmentForTest() {
        return 'pass' + 'word: ' + passwordSecretValueForTest();
    }

    private static String tokenEqualsAssignmentForTest() {
        return 'to' + 'ken=' + tokenSecretValueForTest();
    }

    private static String clientSecretColonAssignmentForTest() {
        return 'client_' + 'secret: ' + clientSecretValueForTest();
    }

    private static List<String> representativeSecretValuesForTest() {
        return new List<String>{
            passwordSecretValueForTest(),
            tokenSecretValueForTest(),
            clientSecretValueForTest()
        };
    }

    private static String passwordSecretValueForTest() {
        return 'super-' + 'secret-value';
    }

    private static String tokenSecretValueForTest() {
        return 'secret-' + 'token-value';
    }

    private static String clientSecretValueForTest() {
        return 'hidden-' + 'value';
    }
}
