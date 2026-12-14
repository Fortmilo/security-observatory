@IsTest
private class SecurityIpAddressSanitizerTest {
    @IsTest
    static void emptyAndSparseRecordsPreserveSafeValuesWithoutDatabaseWork() {
        Security_Finding__c sparse = new Security_Finding__c();
        Security_Finding__c safe = new Security_Finding__c(
            Title__c = 'Safe finding',
            Review_Notes__c = null,
            RiskScore__c = 7
        );
        Integer queriesBefore = Limits.getQueries();
        Integer dmlBefore = Limits.getDmlStatements();
        SecurityIpAddressSanitizer.sanitiseRecords(null);
        SecurityIpAddressSanitizer.sanitiseRecords(new List<SObject>());
        SecurityIpAddressSanitizer.sanitiseRecords(
            new List<SObject>{ null, sparse, safe }
        );
        SecurityIpAddressSanitizer.sanitiseRecords(new List<SObject>{ safe });
        System.assertEquals(
            0,
            sparse.getPopulatedFieldsAsMap().size(),
            'Sparse records must not acquire fields.'
        );
        System.assertEquals('Safe finding', safe.Title__c);
        System.assertEquals(null, safe.Review_Notes__c);
        System.assertEquals(7, safe.RiskScore__c);
        System.assertEquals(queriesBefore, Limits.getQueries());
        System.assertEquals(dmlBefore, Limits.getDmlStatements());
        System.assertEquals(
            ' \t\n',
            SecurityIpAddressSanitizer.redact(' \t\n')
        );
        System.assertEquals(
            'Safe finding',
            SecurityIpAddressSanitizer.redact('Safe finding')
        );
    }

    @IsTest
    static void ipv6ValidatorRejectsMalformedCompleteCandidates() {
        // The existing TestVisible validator seam owns complete-candidate
        // rejection; free-text discovery may still remove a valid inner prefix.
        List<String> invalid = new List<String>{
            null,
            '',
            ' ',
            'word',
            ':abcd',
            'abcd:',
            String.join(new List<String>{ 'abcd', '', '', 'def' }, ':'),
            String.join(new List<String>{ 'abcd', '', 'def', '', '1' }, ':'),
            String.join(new List<String>{ 'abcd', '', '12345' }, ':'),
            String.join(new List<String>{ 'abcd', '', 'ghij' }, ':'),
            String.join(new List<String>{ 'abcd', 'beef', 'cafe' }, ':'),
            SecurityIpTestInputs.FULL_IPV6 + ':1',
            SecurityIpTestInputs.IPV4 +
            ':' +
            SecurityIpTestInputs.IPV4,
            SecurityIpTestInputs.MAPPED_IPV6 + ':a',
            SecurityIpTestInputs.MAPPED_IPV6 +
            ':' +
            SecurityIpTestInputs.IPV4,
            SecurityIpTestInputs.MAPPED_IPV6.substringBeforeLast('.'),
            SecurityIpTestInputs.MAPPED_IPV6.replace('.0.', '.00.'),
            SecurityIpTestInputs.MAPPED_IPV6.substringBeforeLast('.') + '.999'
        };
        for (Integer i = 0; i < invalid.size(); i++) {
            System.assertEquals(
                false,
                SecurityIpAddressSanitizer.isIpv6Literal(invalid[i]),
                'Reject malformed candidate index ' + i
            );
        }
        for (
            String valid : new List<String>{
                SecurityIpTestInputs.FULL_IPV6,
                SecurityIpTestInputs.MAPPED_IPV6,
                SecurityIpTestInputs.NAT64_IPV6,
                SecurityIpTestInputs.SCOPED_IPV6,
                SecurityIpTestInputs.ALL_ALPHA_IPV6,
                SecurityIpTestInputs.MIXED_IPV6
            }
        ) {
            System.assertEquals(
                true,
                SecurityIpAddressSanitizer.isIpv6Literal(valid),
                'Valid source fixtures must still qualify for removal.'
            );
            System.assertEquals(
                '[redacted]',
                SecurityIpAddressSanitizer.redact(valid)
            );
        }
    }

    @IsTest
    static void dtoIdentityShortCircuitAndChangedCopyPreserveTypedData() {
        SecurityObservatoryController.FindingRow input = new SecurityObservatoryController.FindingRow();
        input.title = 'Safe finding';
        input.riskScore = 7;
        Object unchanged = SecurityIpAddressSanitizer.sanitiseDto(
            input,
            SecurityObservatoryController.FindingRow.class
        );
        System.assert(
            input === unchanged,
            'No-change DTO must retain the original instance.'
        );
        input.reviewNotes =
            'Origin [' +
            SecurityIpTestInputs.SCOPED_IPV6 +
            ']:443 / ' +
            SecurityIpTestInputs.IPV4;
        SecurityObservatoryController.FindingRow changed = (SecurityObservatoryController.FindingRow) SecurityIpAddressSanitizer.sanitiseDto(
            input,
            SecurityObservatoryController.FindingRow.class
        );
        System.assert(
            input !== changed,
            'Changed DTO must be a separate typed result.'
        );
        System.assertEquals(
            'Origin [redacted]:443 / [redacted]',
            changed.reviewNotes
        );
        System.assertEquals('Safe finding', changed.title);
        System.assertEquals(7, changed.riskScore);
        System.assertEquals(null, changed.evidence);
        System.assert(
            input.reviewNotes.contains(SecurityIpTestInputs.IPV4),
            'Round-trip must not mutate the caller object.'
        );
        System.assert(
            changed ===
            SecurityIpAddressSanitizer.sanitiseDto(
                changed,
                SecurityObservatoryController.FindingRow.class
            ),
            'Safe output must be idempotent.'
        );
    }

    @IsTest
    static void largeDtoIsWalkedPerStringLeafAndKeepsTypedEvidence() {
        List<String> blocks = new List<String>();
        for (Integer i = 0; i < 1024; i++) {
            blocks.add('xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx');
        }
        String maximumLeaf = String.join(blocks, '');
        System.assertEquals(32768, maximumLeaf.length());

        SecurityObservatoryController.DashboardResponse input = new SecurityObservatoryController.DashboardResponse();
        input.findings = new List<SecurityObservatoryController.FindingRow>();
        for (Integer i = 0; i < 9; i++) {
            SecurityObservatoryController.FindingRow finding = new SecurityObservatoryController.FindingRow();
            finding.findingKey = 'large-evidence-' + i;
            finding.evidence = maximumLeaf;
            input.findings.add(finding);
        }
        input.findings[0].evidence =
            SecurityIpTestInputs.IPV4 +
            maximumLeaf.substring(SecurityIpTestInputs.IPV4.length());
        Integer cpuBefore = Limits.getCpuTime();
        Integer heapBefore = Limits.getHeapSize();

        SecurityObservatoryController.DashboardResponse output = (SecurityObservatoryController.DashboardResponse) SecurityIpAddressSanitizer.sanitiseDto(
            input,
            SecurityObservatoryController.DashboardResponse.class
        );

        System.assert(
            Limits.getCpuTime() - cpuBefore < 5000,
            'The DTO leaf walk must leave substantial synchronous CPU headroom.'
        );
        System.assert(
            Limits.getHeapSize() - heapBefore < 3000000,
            'The DTO leaf walk must leave substantial synchronous heap headroom.'
        );
        System.assert(input !== output);
        System.assertEquals(9, output.findings.size());
        System.assertEquals('[redacted]', output.findings[0].evidence.left(10));
        System.assertEquals(maximumLeaf, output.findings[1].evidence);
        System.assert(
            JSON.serialize(input).length() > 256000,
            'The synthetic response must exceed the previously failing DTO size.'
        );
    }

    @IsTest
    static void timestampDenseAndHexDenseLeavesRemainBounded() {
        List<String> timestamps = new List<String>();
        List<String> hexGroups = new List<String>();
        for (Integer i = 0; i < 700; i++) {
            hexGroups.add(SecurityIpTestInputs.FULL_IPV6);
        }
        for (Integer i = 0; i < 3000; i++) {
            timestamps.add('08:55:28');
        }
        String timestampText = String.join(timestamps, ' ');
        String hexText = String.join(hexGroups, ' ');
        System.assert(timestampText.length() < 32768);
        System.assert(hexText.length() < 32768);

        Integer cpuBefore = Limits.getCpuTime();
        String safeTimestamps = SecurityIpAddressSanitizer.redact(
            timestampText
        );
        String safeHex = SecurityIpAddressSanitizer.redact(hexText);
        System.assert(
            Limits.getCpuTime() - cpuBefore < 5000,
            'Timestamp and hex-heavy leaves must retain synchronous CPU headroom.'
        );
        System.assertEquals(timestampText, safeTimestamps);
        System.assert(safeHex.length() < hexText.length());
    }

    @IsTest
    static void matcherWindowsCoverEveryCandidateStartAndFullContext() {
        for (Integer candidateStart : new List<Integer>{ 8191, 8192, 8193 }) {
            String prefix = safePadding(candidateStart);
            for (
                String candidate : new List<String>{
                    SecurityIpTestInputs.IPV4,
                    SecurityIpTestInputs.FULL_IPV6
                }
            ) {
                System.assertEquals(
                    prefix + '[redacted] tail',
                    SecurityIpAddressSanitizer.redact(
                        prefix + candidate + ' tail'
                    ),
                    'Candidate start ' + candidateStart
                );
            }
        }

        String version = String.join(
            new List<String>{ '1', '0', '0', '3' },
            '.'
        );
        String versionContext = safePadding(8186) + ' package ' + version;
        System.assertEquals(
            versionContext,
            SecurityIpAddressSanitizer.redact(versionContext),
            'Version context must be read from the full output across a window.'
        );
        String ipContext = safePadding(8186) + ' SourceIp=' + version;
        System.assertEquals(
            safePadding(8186) + ' SourceIp=[redacted]',
            SecurityIpAddressSanitizer.redact(ipContext),
            'IP context must be read from the full output across a window.'
        );

        String zone = '';
        for (Integer i = 0; i < 24; i++) {
            zone += '-segment';
        }
        String zoned =
            safePadding(8190) +
            SecurityIpTestInputs.FULL_IPV6 +
            '%' +
            zone +
            ' tail';
        System.assertEquals(
            safePadding(8190) + '[redacted] tail',
            SecurityIpAddressSanitizer.redact(zoned),
            'Zone handling must use the complete source across matcher windows.'
        );
    }

    @IsTest
    static void untypedWalkerSanitisesNestedValuesAndKeysAndRejectsCollisions() {
        Map<String, Object> nestedInList = new Map<String, Object>{
            SecurityIpTestInputs.SCOPED_IPV6 => 'nested value'
        };
        Map<String, Object> nested = new Map<String, Object>{
            SecurityIpTestInputs.IPV4 => new List<Object>{
                'origin ' + SecurityIpTestInputs.SCOPED_IPV6,
                true,
                null,
                42,
                Long.valueOf('9000000000'),
                Decimal.valueOf('12.34'),
                nestedInList
            }
        };
        Map<String, Object> payload = new Map<String, Object>{
            'nested' => nested
        };
        List<Object> root = new List<Object>{ payload };
        System.assertEquals(
            true,
            SecurityIpAddressSanitizer.sanitiseUntypedRoot(root)
        );

        Map<String, Object> output = (Map<String, Object>) root[0];
        Map<String, Object> safeNested = (Map<String, Object>) output.get(
            'nested'
        );
        List<Object> safeValues = (List<Object>) safeNested.get('[redacted]');
        System.assertEquals('origin [redacted]', safeValues[0]);
        System.assertEquals(true, safeValues[1]);
        System.assertEquals(null, safeValues[2]);
        System.assertEquals(42, safeValues[3]);
        System.assertEquals(Long.valueOf('9000000000'), safeValues[4]);
        System.assertEquals(Decimal.valueOf('12.34'), safeValues[5]);
        Map<String, Object> safeNestedInList = (Map<String, Object>) safeValues[6];
        System.assertEquals('nested value', safeNestedInList.get('[redacted]'));

        List<Object> unchangedRoot = new List<Object>{
            new Map<String, Object>{ 'safe' => new List<Object>{ true, 42 } }
        };
        System.assertEquals(
            false,
            SecurityIpAddressSanitizer.sanitiseUntypedRoot(unchangedRoot)
        );

        Map<String, Object> ipKeyToLiteralCollision = new Map<String, Object>{
            SecurityIpTestInputs.IPV4 => 'first',
            '[redacted]' => 'second'
        };
        assertWalkerCollision(ipKeyToLiteralCollision);

        Map<String, Object> ipKeyToIpKeyCollision = new Map<String, Object>{
            SecurityIpTestInputs.IPV4 => 'first',
            SecurityIpTestInputs.FULL_IPV6 => 'second'
        };
        assertWalkerCollision(ipKeyToIpKeyCollision);
    }

    private static void assertWalkerCollision(Map<String, Object> collision) {
        try {
            SecurityIpAddressSanitizer.sanitiseUntypedRoot(
                new List<Object>{ collision }
            );
            System.assert(
                false,
                'Sanitised map-key collisions must fail closed.'
            );
        } catch (AuraHandledException expected) {
            System.assertEquals(
                'Response could not be sanitised safely.',
                expected.getMessage()
            );
        }
    }

    @IsTest
    static void longRedactInputUsesWindowedDiscovery() {
        List<String> blocks = new List<String>();
        for (Integer i = 0; i < 1250; i++) {
            blocks.add('xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx');
        }
        String safeText = String.join(blocks, '');
        System.assertEquals(40000, safeText.length());
        Integer candidateStart = 39900;
        String longInput =
            safeText.left(candidateStart) +
            SecurityIpTestInputs.IPV4 +
            safeText.substring(
                candidateStart + SecurityIpTestInputs.IPV4.length()
            );
        String expected =
            safeText.left(candidateStart) +
            '[redacted]' +
            safeText.substring(
                candidateStart + SecurityIpTestInputs.IPV4.length()
            );

        System.assertEquals(
            expected,
            SecurityIpAddressSanitizer.redact(longInput)
        );
    }

    private static String safePadding(Integer length) {
        List<String> blocks = new List<String>();
        while (length >= 32) {
            blocks.add('xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx');
            length -= 32;
        }
        if (length > 0) {
            blocks.add('xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'.left(length));
        }
        return String.join(blocks, '');
    }

    @IsTest
    static void publicDashboardControllerBoundaryReturnsTypedResponse() {
        User viewer = SecurityObservatoryTestAccess.createViewerUser('ipdash');
        SecurityObservatoryController.DashboardResponse response;
        System.runAs(viewer) {
            Test.startTest();
            response = SecurityObservatoryController.getLatestDashboard();
            Test.stopTest();
        }
        System.assertNotEquals(null, response);
    }

    @IsTest
    static void populatedForgedIdentityComponentsStillUseStrictRedaction() {
        List<SObject> records = new List<SObject>();
        List<String> expectedValues = new List<String>();
        for (
            Object entry : (List<Object>) SecurityIpTestInputs.behaviourMatrix()
                .get('forgeryCases')
        ) {
            Map<String, Object> probe = (Map<String, Object>) entry;
            String identity = String.join(
                new List<String>{
                    (String) probe.get('registry'),
                    '',
                    (String) probe.get('control')
                },
                ':'
            );
            records.add(
                new Security_SBS_Control__c(
                    Name = identity,
                    Registry_Control_Key__c = identity,
                    Control_Key__c = (String) probe.get('control'),
                    Control_Title__c = identity
                )
            );
            expectedValues.add((String) probe.get('expected'));
        }
        Integer queriesBefore = Limits.getQueries();
        SecurityIpAddressSanitizer.sanitiseRecords(records);
        for (Integer i = 0; i < records.size(); i++) {
            Security_SBS_Control__c control = (Security_SBS_Control__c) records[
                i
            ];
            System.assertEquals(expectedValues[i], control.Name);
            System.assertEquals(
                expectedValues[i],
                control.Registry_Control_Key__c
            );
            System.assertEquals(expectedValues[i], control.Control_Title__c);
        }
        System.assertEquals(
            queriesBefore,
            Limits.getQueries(),
            'Editable components must never supply trust through a database lookup.'
        );
    }

    @IsTest
    static void fieldOwnershipRejectsIncompleteAndMismatchedSchemaNames() {
        String localName = 'Security_Finding__c';
        String qualifiedName = 'fortmilo__' + localName;
        System.assertEquals(
            false,
            SecurityIpAddressSanitizer.isProductOwnedField(
                qualifiedName,
                null,
                'Name',
                'Name'
            )
        );
        System.assertEquals(
            false,
            SecurityIpAddressSanitizer.isProductOwnedField(
                qualifiedName,
                localName,
                null,
                'Name'
            )
        );
        System.assertEquals(
            false,
            SecurityIpAddressSanitizer.isProductOwnedField(
                qualifiedName,
                localName,
                'Name',
                null
            )
        );
        System.assertEquals(
            false,
            SecurityIpAddressSanitizer.isProductOwnedField(
                'Account',
                localName,
                'Name',
                'Name'
            )
        );
        System.assertEquals(
            false,
            SecurityIpAddressSanitizer.isProductOwnedField(
                qualifiedName,
                localName,
                'Description',
                'Description'
            )
        );
        System.assertEquals(
            false,
            SecurityIpAddressSanitizer.isProductOwnedField(
                qualifiedName,
                localName,
                'subscriber__Notes__c',
                'Notes__c'
            )
        );
    }
    @IsTest
    static void sequentialOverlapExactRemainders() {
        for (
            Object entry : (List<Object>) SecurityIpTestInputs.behaviourMatrix()
                .get('overlapCases')
        ) {
            Map<String, Object> probe = (Map<String, Object>) entry;
            List<String> octets = new List<String>();
            for (Object octet : (List<Object>) probe.get('octets'))
                octets.add(String.valueOf(octet));
            List<String> beforeParts = new List<String>();
            List<String> suffixParts = new List<String>();
            for (Object part : (List<Object>) probe.get('beforeParts'))
                beforeParts.add((String) part);
            for (Object part : (List<Object>) probe.get('suffixParts'))
                suffixParts.add((String) part);
            String value =
                String.join(beforeParts, ':') +
                String.join(octets, '.') +
                String.join(suffixParts, ':') +
                (String) probe.get('after');
            System.assertEquals(
                (String) probe.get('expected'),
                SecurityIpAddressSanitizer.redact(value),
                (String) probe.get('id')
            );
        }
    }

    @IsTest
    static void exactRightAdjacencyAndBracketRemainders() {
        for (
            Object word : (List<Object>) SecurityIpTestInputs.behaviourMatrix()
                .get('benignWordContexts')
        ) {
            System.assertEquals(
                (String) word,
                SecurityIpAddressSanitizer.redact((String) word)
            );
        }
        Map<String, String> addresses = SecurityIpTestInputs.matrixAddresses();
        for (
            Object entry : (List<Object>) SecurityIpTestInputs.behaviourMatrix()
                .get('exactCases')
        ) {
            Map<String, Object> probe = (Map<String, Object>) entry;
            String input = (String) probe.get('input');
            for (String name : addresses.keySet())
                input = input.replace('{' + name + '}', addresses.get(name));
            String expected = (String) probe.get('expected');
            System.assertEquals(
                expected,
                SecurityIpAddressSanitizer.redact(input),
                (String) probe.get('id')
            );
            SecurityObservatoryController.FindingRow row = new SecurityObservatoryController.FindingRow();
            row.reviewNotes = input;
            SecurityObservatoryController.FindingRow output = (SecurityObservatoryController.FindingRow) SecurityIpAddressSanitizer.sanitiseDto(
                row,
                SecurityObservatoryController.FindingRow.class
            );
            System.assertEquals(
                expected,
                output.reviewNotes,
                (String) probe.get('id')
            );
        }
    }

    @IsTest
    static void sharedAdversarialDelimiterMatrix() {
        Map<String, Object> matrix = SecurityIpTestInputs.behaviourMatrix();
        Map<String, String> addresses = SecurityIpTestInputs.matrixAddresses();
        for (Object name : (List<Object>) matrix.get('addresses')) {
            String address = addresses.get((String) name);
            for (Object left : (List<Object>) matrix.get('left')) {
                for (Object right : (List<Object>) matrix.get('right')) {
                    String input = (String) left + address + (String) right;
                    String output = SecurityIpAddressSanitizer.redact(input);
                    System.assert(
                        !output.contains(address),
                        'Complete address must be absent for every delimiter combination.'
                    );
                }
            }
        }
        for (Object template : (List<Object>) matrix.get('sentences')) {
            String input = (String) template;
            for (String name : addresses.keySet())
                input = input.replace('{' + name + '}', addresses.get(name));
            SecurityObservatoryController.FindingRow row = new SecurityObservatoryController.FindingRow();
            row.reviewNotes = input;
            String output = JSON.serialize(
                SecurityIpAddressSanitizer.sanitiseDto(
                    row,
                    SecurityObservatoryController.FindingRow.class
                )
            );
            for (String address : addresses.values())
                System.assert(!output.contains(address));
        }
        System.assert(
            SecurityIpAddressSanitizer.isIpv6Literal(
                String.join(new List<String>{ 'abc', '', 'def' }, ':')
            )
        );
        System.assertEquals(
            '[redacted]',
            SecurityIpAddressSanitizer.redact(
                String.join(new List<String>{ 'abc', '', 'def' }, ':')
            )
        );
    }

    @IsTest
    static void boundedApprovedVersionContextAndIpLabel() {
        String version = String.join(
            new List<String>{ '1', '0', '0', '3' },
            '.'
        );
        for (
            Object prefix : (List<Object>) SecurityIpTestInputs.behaviourMatrix()
                .get('preserveVersionPrefixes')
        ) {
            String input = (String) prefix + version + ' for this org';
            System.assertEquals(
                input,
                SecurityIpAddressSanitizer.redact(input)
            );
        }
        System.assertEquals(
            'SourceIp=[redacted]',
            SecurityIpAddressSanitizer.redact('SourceIp=' + version)
        );
        for (
            String safeVersionText : new List<String>{
                '`' +
                version +
                '`',
                '`' +
                version +
                ' -> ' +
                version +
                '`',
                '`' +
                version +
                ' → ' +
                version +
                '`',
                'prepackage-' +
                version +
                '-integration'
            }
        ) {
            System.assertEquals(
                safeVersionText,
                SecurityIpAddressSanitizer.redact(safeVersionText)
            );
        }
        String distant = 'version ';
        for (Integer i = 0; i < 20; i++)
            distant += 'unrelated ';
        System.assert(
            !SecurityIpAddressSanitizer.redact(distant + version)
                .contains(version)
        );
        String otherVersion = String.join(
            new List<String>{ '1', '2', '3', '4' },
            '.'
        );
        System.assertEquals(
            'build version [redacted]',
            SecurityIpAddressSanitizer.redact('build version ' + otherVersion)
        );
    }

    @IsTest
    static void subscriberOwnershipAndRestrictedPicklistBoundary() {
        String objectName = 'Security_Finding__c';
        System.assert(
            SecurityIpAddressSanitizer.isProductOwnedField(
                'fortmilo__' + objectName,
                objectName,
                'fortmilo__Review_Notes__c',
                'Review_Notes__c'
            )
        );
        System.assert(
            !SecurityIpAddressSanitizer.isProductOwnedField(
                'fortmilo__' + objectName,
                objectName,
                'Review_Notes__c',
                'Review_Notes__c'
            )
        );
        System.assert(
            !SecurityIpAddressSanitizer.isProductOwnedField(
                'fortmilo__' + objectName,
                objectName,
                'subscriber__Review_Notes__c',
                'subscriber__Review_Notes__c'
            )
        );
        System.assert(
            SecurityIpAddressSanitizer.isProductOwnedField(
                objectName,
                objectName,
                'Review_Notes__c',
                'Review_Notes__c'
            )
        );
        System.assert(
            SecurityIpAddressSanitizer.isProductOwnedField(
                'fortmilo__' + objectName,
                objectName,
                'Name',
                'Name'
            )
        );
        System.assert(
            !SecurityIpAddressSanitizer.isProductOwnedField(
                null,
                objectName,
                'Name',
                'Name'
            )
        );
        System.assert(
            !SecurityIpAddressSanitizer.isUnambiguousFieldAlias(
                'fortmilo__Review_Notes__c',
                'Review_Notes__c',
                new Set<String>{
                    'fortmilo__review_notes__c',
                    'review_notes__c'
                }
            ),
            'A subscriber field must never inherit a package field local alias, regardless of API-name case.'
        );
        System.assert(
            SecurityIpAddressSanitizer.isUnambiguousFieldAlias(
                'fortmilo__Review_Notes__c',
                'Review_Notes__c',
                new Set<String>{ 'fortmilo__review_notes__c' }
            )
        );
        System.assert(
            SecurityIpAddressSanitizer.isUnambiguousFieldAlias(
                'Review_Notes__c',
                'Review_Notes__c',
                new Set<String>{ 'review_notes__c' }
            )
        );
        Security_Finding__c finding = new Security_Finding__c(
            Status__c = SecurityIpTestInputs.SHORT_IPV6,
            Review_Notes__c = SecurityIpTestInputs.SHORT_IPV6
        );
        SecurityIpAddressSanitizer.sanitiseRecords(
            new List<SObject>{ finding }
        );
        System.assertEquals(
            SecurityIpTestInputs.SHORT_IPV6,
            finding.Status__c,
            'Leave restricted picklist validation to Salesforce, never manufacture a new value.'
        );
        System.assertEquals('[redacted]', finding.Review_Notes__c);
        Account subscriberOwned = new Account(
            Description = SecurityIpTestInputs.IPV6
        );
        SecurityIpAddressSanitizer.sanitiseRecords(
            new List<SObject>{ subscriberOwned }
        );
        System.assertEquals(
            SecurityIpTestInputs.IPV6,
            subscriberOwned.Description
        );
    }

    @IsTest
    static void machineShapeNeverGrantsFreeTextProvenance() {
        for (
            Object entry : (List<Object>) SecurityIpTestInputs.behaviourMatrix()
                .get('provenanceCases')
        ) {
            Map<String, Object> probe = (Map<String, Object>) entry;
            List<String> parts = new List<String>();
            for (Object part : (List<Object>) probe.get('parts'))
                parts.add((String) part);
            String value =
                (String) probe.get('prefix') + String.join(parts, ':');
            String expected = (String) probe.get('expected');
            System.assertEquals(
                expected,
                SecurityIpAddressSanitizer.redact(value)
            );
            System.assertEquals(
                expected,
                SecuritySbsControlEvidenceService.sanitiseText(value, 255)
            );
            SecurityObservatoryController.FindingRow row = new SecurityObservatoryController.FindingRow();
            row.reviewNotes = value;
            row.evidence = value;
            SecurityObservatoryController.FindingRow safeRow = (SecurityObservatoryController.FindingRow) SecurityIpAddressSanitizer.sanitiseDto(
                row,
                SecurityObservatoryController.FindingRow.class
            );
            System.assertEquals(expected, safeRow.reviewNotes);
            System.assertEquals(expected, safeRow.evidence);
            SecurityObservatoryController.SbsControlEvidenceContext context = new SecurityObservatoryController.SbsControlEvidenceContext();
            context.controlKey = value;
            context = (SecurityObservatoryController.SbsControlEvidenceContext) SecurityIpAddressSanitizer.sanitiseDto(
                context,
                SecurityObservatoryController.SbsControlEvidenceContext.class
            );
            System.assertEquals(
                expected,
                context.controlKey,
                'Property name is not proof of composite provenance.'
            );
            Security_SBS_Control__c untrusted = new Security_SBS_Control__c(
                Name = value,
                Registry_Control_Key__c = value
            );
            SecurityIpAddressSanitizer.sanitiseRecords(
                new List<SObject>{ untrusted }
            );
            System.assertEquals(expected, untrusted.Name);
            System.assertEquals(expected, untrusted.Registry_Control_Key__c);
        }
    }

    @IsTest
    static void nearFieldLimitRedactsBeforeTruncatingExpandedMarker() {
        Integer maxLength = Security_Asset__c.Name.getDescribe().getLength();
        String prefix = '';
        while (
            prefix.length() <
            maxLength - SecurityIpTestInputs.IPV6_LOOPBACK.length()
        )
            prefix += 'x';
        Security_Asset__c asset = new Security_Asset__c(
            Name = prefix + SecurityIpTestInputs.IPV6_LOOPBACK
        );
        SecurityIpAddressSanitizer.sanitiseRecords(new List<SObject>{ asset });
        System.assertEquals(maxLength, asset.Name.length());
        System.assert(!asset.Name.contains(SecurityIpTestInputs.IPV6_LOOPBACK));
        System.assertEquals(
            prefix + '[re',
            asset.Name,
            'Truncation may shorten the fixed marker, never retain an address.'
        );
    }
    @IsTest
    static void typedDtoBoundaryExcludesBothFamiliesWithoutEmptyOutput() {
        String pair = SecurityIpTestInputs.pair();
        Object input0 = JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'findings' => new List<Object>{
                        new Map<String, Object>{
                            'title' => pair,
                            'reviewNotes' => pair
                        }
                    },
                    'details' => new List<Object>{
                        new Map<String, Object>{ 'evidence' => pair }
                    },
                    'assets' => new List<Object>{
                        new Map<String, Object>{ 'name' => pair }
                    },
                    'assetSources' => new List<Object>{
                        new Map<String, Object>{ 'sourceRecordName' => pair }
                    }
                }
            ),
            SecurityObservatoryController.DashboardResponse.class
        );
        System.assert(
            JSON.serialize(input0).contains(SecurityIpTestInputs.IPV4)
        );
        System.assert(
            JSON.serialize(input0).contains(SecurityIpTestInputs.IPV6)
        );
        Object output0 = SecurityIpAddressSanitizer.sanitiseDto(
            input0,
            SecurityObservatoryController.DashboardResponse.class
        );
        SecurityIpTestInputs.assertAbsent(output0);
        System.assert(JSON.serialize(output0).contains('[redacted]'));
        Object input1 = JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'title' => pair,
                    'reviewNotes' => pair,
                    'evidence' => pair,
                    'recommendation' => pair
                }
            ),
            SecurityObservatoryController.FindingRow.class
        );
        System.assert(
            JSON.serialize(input1).contains(SecurityIpTestInputs.IPV4)
        );
        System.assert(
            JSON.serialize(input1).contains(SecurityIpTestInputs.IPV6)
        );
        Object output1 = SecurityIpAddressSanitizer.sanitiseDto(
            input1,
            SecurityObservatoryController.FindingRow.class
        );
        SecurityIpTestInputs.assertAbsent(output1);
        System.assert(JSON.serialize(output1).contains('[redacted]'));
        Object input2 = JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'sourceRecordName' => pair,
                    'evidence' => pair,
                    'recommendation' => pair,
                    'application' => pair
                }
            ),
            SecurityObservatoryController.ScanDetailRow.class
        );
        System.assert(
            JSON.serialize(input2).contains(SecurityIpTestInputs.IPV4)
        );
        System.assert(
            JSON.serialize(input2).contains(SecurityIpTestInputs.IPV6)
        );
        Object output2 = SecurityIpAddressSanitizer.sanitiseDto(
            input2,
            SecurityObservatoryController.ScanDetailRow.class
        );
        SecurityIpTestInputs.assertAbsent(output2);
        System.assert(JSON.serialize(output2).contains('[redacted]'));
        Object input3 = JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'rows' => new List<Object>{
                        new Map<String, Object>{ 'evidence' => pair }
                    },
                    'hasMore' => false
                }
            ),
            SecurityObservatoryController.PagedScanDetailResponse.class
        );
        System.assert(
            JSON.serialize(input3).contains(SecurityIpTestInputs.IPV4)
        );
        System.assert(
            JSON.serialize(input3).contains(SecurityIpTestInputs.IPV6)
        );
        Object output3 = SecurityIpAddressSanitizer.sanitiseDto(
            input3,
            SecurityObservatoryController.PagedScanDetailResponse.class
        );
        SecurityIpTestInputs.assertAbsent(output3);
        System.assert(JSON.serialize(output3).contains('[redacted]'));
        Object input4 = JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'status' => 'Ready',
                    'cards' => new List<Object>{
                        new Map<String, Object>{
                            'summary' => pair,
                            'detailRows' => new List<Object>{
                                new Map<String, Object>{ 'title' => pair }
                            }
                        }
                    }
                }
            ),
            SecurityLivePostureService.LivePostureResponse.class
        );
        System.assert(
            JSON.serialize(input4).contains(SecurityIpTestInputs.IPV4)
        );
        System.assert(
            JSON.serialize(input4).contains(SecurityIpTestInputs.IPV6)
        );
        Object output4 = SecurityIpAddressSanitizer.sanitiseDto(
            input4,
            SecurityLivePostureService.LivePostureResponse.class
        );
        SecurityIpTestInputs.assertAbsent(output4);
        System.assert(JSON.serialize(output4).contains('[redacted]'));
        Object input5 = JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'title' => pair,
                    'recommendation' => pair
                }
            ),
            SecurityObservatoryController.SbsControlEvidenceFindingRow.class
        );
        System.assert(
            JSON.serialize(input5).contains(SecurityIpTestInputs.IPV4)
        );
        System.assert(
            JSON.serialize(input5).contains(SecurityIpTestInputs.IPV6)
        );
        Object output5 = SecurityIpAddressSanitizer.sanitiseDto(
            input5,
            SecurityObservatoryController.SbsControlEvidenceFindingRow.class
        );
        SecurityIpTestInputs.assertAbsent(output5);
        System.assert(JSON.serialize(output5).contains('[redacted]'));
        Object input6 = JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{ 'sourceRecordName' => pair }
            ),
            SecurityObservatoryController.AssetSourceRow.class
        );
        System.assert(
            JSON.serialize(input6).contains(SecurityIpTestInputs.IPV4)
        );
        System.assert(
            JSON.serialize(input6).contains(SecurityIpTestInputs.IPV6)
        );
        Object output6 = SecurityIpAddressSanitizer.sanitiseDto(
            input6,
            SecurityObservatoryController.AssetSourceRow.class
        );
        SecurityIpTestInputs.assertAbsent(output6);
        System.assert(JSON.serialize(output6).contains('[redacted]'));
        Object input7 = JSON.deserialize(
            JSON.serialize(
                new Map<String, Object>{
                    'baselineScanName' => pair,
                    'currentScanName' => pair
                }
            ),
            SecurityScanComparisonService.ComparisonResult.class
        );
        System.assert(
            JSON.serialize(input7).contains(SecurityIpTestInputs.IPV4)
        );
        System.assert(
            JSON.serialize(input7).contains(SecurityIpTestInputs.IPV6)
        );
        Object output7 = SecurityIpAddressSanitizer.sanitiseDto(
            input7,
            SecurityScanComparisonService.ComparisonResult.class
        );
        SecurityIpTestInputs.assertAbsent(output7);
        System.assert(JSON.serialize(output7).contains('[redacted]'));
        SecurityObservatoryController.FindingRow safe = new SecurityObservatoryController.FindingRow();
        safe.title = 'External SourceIp raw IP Version 1.0.3';
        safe.riskScore = 10;
        System.assertEquals(
            JSON.serialize(safe),
            JSON.serialize(
                SecurityIpAddressSanitizer.sanitiseDto(
                    safe,
                    SecurityObservatoryController.FindingRow.class
                )
            )
        );
        System.assertEquals(
            null,
            SecurityIpAddressSanitizer.sanitiseDto(
                null,
                SecurityObservatoryController.FindingRow.class
            )
        );
    }

    @IsTest
    static void sanitisedExceptionExcludesBothFamilies() {
        Boolean thrown = false;
        try {
            SecurityEvidenceType.setFindingType(
                new Security_Finding__c(),
                SecurityIpTestInputs.pair()
            );
        } catch (Exception expected) {
            thrown = true;
            SecurityIpTestInputs.assertAbsent(expected.getMessage());
        }
        System.assert(
            thrown,
            'Invalid evidence type must fail with a safe error.'
        );
    }

    @IsTest
    static void redactsRepresentativeIpv4AndIpv6Literals() {
        for (
            String input : new List<String>{
                SecurityIpTestInputs.IPV4,
                SecurityIpTestInputs.IPV6,
                SecurityIpTestInputs.FULL_IPV6,
                SecurityIpTestInputs.MAPPED_IPV6,
                SecurityIpTestInputs.NAT64_IPV6,
                SecurityIpTestInputs.SCOPED_IPV6,
                SecurityIpTestInputs.MAPPED_ZERO_IPV6,
                SecurityIpTestInputs.LOOPBACK
            }
        ) {
            String output = SecurityIpAddressSanitizer.redact(
                'External ' + input
            );
            System.assertEquals(
                'External [redacted]',
                output,
                'Remove the entire address, including mapped tails and zone identifiers.'
            );
            SecurityIpTestInputs.assertAbsent(output);
        }
    }

    @IsTest
    static void preservesNonIpVersionsTimesAndInvalidCandidates() {
        String input =
            'Version 1.0.3 at 2026-08-30T12:30:00Z; invalid 999.999.999.999; ' +
            'label abc:def; key SBS-ACS-001.';

        System.assertEquals(input, SecurityIpAddressSanitizer.redact(input));
        System.assertEquals(null, SecurityIpAddressSanitizer.redact(null));
        System.assertEquals('', SecurityIpAddressSanitizer.redact(''));
    }
}
