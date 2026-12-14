@IsTest
private class SecurityIpPersistenceTest {
    @IsTest
    static void machineShapedReviewNotesRealDmlAndController() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ipm5notes');
        System.runAs(admin) {
            Security_Scan__c scan = buildScan('REQ049D-M5');
            insert scan;
            List<Security_Finding__c> findings = new List<Security_Finding__c>();
            List<String> submitted = new List<String>();
            List<String> expected = new List<String>();
            List<String> addresses = new List<String>();
            for (
                Object entry : (List<Object>) SecurityIpTestInputs.behaviourMatrix()
                    .get('provenanceCases')
            ) {
                Map<String, Object> probe = (Map<String, Object>) entry;
                List<String> parts = new List<String>();
                for (Object part : (List<Object>) probe.get('parts'))
                    parts.add((String) part);
                String rawAddress = String.join(parts, ':')
                    .substringBefore('-');
                String value =
                    (String) probe.get('prefix') + String.join(parts, ':');
                submitted.add(value);
                expected.add((String) probe.get('expected'));
                addresses.add(rawAddress);
                Security_Finding__c finding = buildFinding(scan.Id, null);
                finding.FindingKey__c =
                    'REQ049D-M5-' + String.valueOf(findings.size());
                finding.Review_Notes__c = value;
                finding.Evidence__c = value;
                findings.add(finding);
            }
            insert findings;
            Map<Id, Security_Finding__c> saved = new Map<Id, Security_Finding__c>(
                [
                    SELECT Review_Notes__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE Id IN :findings
                ]
            );
            for (Integer i = 0; i < findings.size(); i++) {
                System.assertEquals(
                    expected[i],
                    saved.get(findings[i].Id).Review_Notes__c,
                    'Insert re-query'
                );
                System.assertEquals(
                    expected[i],
                    saved.get(findings[i].Id).Evidence__c
                );
                findings[i].Review_Notes__c = 'Updated ' + submitted[i];
            }
            update findings;
            saved = new Map<Id, Security_Finding__c>(
                [
                    SELECT Review_Notes__c
                    FROM Security_Finding__c
                    WHERE Id IN :findings
                ]
            );
            for (Integer i = 0; i < findings.size(); i++) {
                System.assertEquals(
                    'Updated ' + expected[i],
                    saved.get(findings[i].Id).Review_Notes__c,
                    'Update re-query'
                );
                SecurityObservatoryController.FindingReviewResult result = SecurityObservatoryController.updateFindingReview(
                    findings[i].Id,
                    'Reviewed',
                    submitted[i],
                    null
                );
                System.assertEquals(expected[i], result.reviewNotes);
                System.assertEquals(
                    'Finding review saved. Address-like values were removed from the review note.',
                    result.message
                );
                System.assert(
                    !JSON.serialize(result).contains(submitted[i]),
                    'Raw original never echoed by controller DTO.'
                );
                System.assert(
                    !JSON.serialize(result).contains(addresses[i]),
                    'Complete address never echoed.'
                );
                SecurityObservatoryController.FindingReviewResult safeSave = SecurityObservatoryController.updateFindingReview(
                    findings[i].Id,
                    'Reviewed',
                    expected[i],
                    null
                );
                System.assertEquals('Finding review saved.', safeSave.message);
            }
            saved = new Map<Id, Security_Finding__c>(
                [
                    SELECT Review_Notes__c, Evidence__c
                    FROM Security_Finding__c
                    WHERE Id IN :findings
                ]
            );
            String dashboard = JSON.serialize(
                SecurityObservatoryController.getDashboardByScanId(scan.Id)
            );
            for (Integer i = 0; i < findings.size(); i++) {
                System.assertEquals(
                    expected[i],
                    saved.get(findings[i].Id).Review_Notes__c,
                    'Controller persistence re-query'
                );
                System.assert(!dashboard.contains(submitted[i]));
                System.assert(!dashboard.contains(addresses[i]));
            }
        }
    }

    @IsTest
    static void allAlphaReviewCafeRealPersistence() {
        assertAllAlphaPersistence(
            'ipalphacafe',
            'Review: attacker at ' +
                SecurityIpTestInputs.matrixAddresses().get('CAFE9') +
                ' retried',
            'Review: attacker at [redacted]9 retried'
        );
    }

    @IsTest
    static void allAlphaBlockedBeefRealPersistence() {
        assertAllAlphaPersistence(
            'ipalphabeef',
            'Blocked ' + SecurityIpTestInputs.ALL_ALPHA_IPV6 + '_source',
            'Blocked [redacted]_source'
        );
    }

    private static void assertAllAlphaPersistence(
        String userKey,
        String submitted,
        String expected
    ) {
        User admin = SecurityObservatoryTestAccess.createAdminUser(userKey);
        System.runAs(admin) {
            Security_Scan__c scan = buildScan('REQ049D-' + userKey);
            insert scan;
            Security_Finding__c finding = buildFinding(scan.Id, null);
            finding.Review_Notes__c = submitted;
            insert finding;
            Security_Finding__c saved = [
                SELECT Review_Notes__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
            ];
            assertAllAlphaOutput(saved, submitted);
            System.assertEquals(
                expected,
                saved.Review_Notes__c,
                'Insert/re-query must preserve benign remainder.'
            );
            finding.Review_Notes__c = 'Updated ' + submitted;
            update finding;
            saved = [
                SELECT Review_Notes__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
            ];
            assertAllAlphaOutput(saved, submitted);
            System.assertEquals(
                'Updated ' + expected,
                saved.Review_Notes__c,
                'Update/re-query must preserve benign remainder.'
            );
            SecurityObservatoryController.FindingReviewResult changed = SecurityObservatoryController.updateFindingReview(
                finding.Id,
                'Reviewed',
                submitted,
                null
            );
            System.assertEquals(expected, changed.reviewNotes);
            System.assertEquals(
                'Finding review saved. Address-like values were removed from the review note.',
                changed.message
            );
            assertAllAlphaOutput(changed, submitted);
            saved = [
                SELECT Review_Notes__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
            ];
            assertAllAlphaOutput(saved, submitted);
            System.assertEquals(expected, saved.Review_Notes__c);
            SecurityObservatoryController.FindingReviewResult unchanged = SecurityObservatoryController.updateFindingReview(
                finding.Id,
                'Reviewed',
                expected,
                null
            );
            System.assertEquals(expected, unchanged.reviewNotes);
            System.assertEquals('Finding review saved.', unchanged.message);
            assertAllAlphaOutput(unchanged, submitted);
            System.assertEquals(
                expected,
                [
                    SELECT Review_Notes__c
                    FROM Security_Finding__c
                    WHERE Id = :finding.Id
                ]
                .Review_Notes__c
            );
        }
    }

    private static void assertAllAlphaOutput(Object output, String submitted) {
        String serialised = JSON.serialize(output);
        System.assert(
            !serialised.contains(submitted),
            'Never echo original submitted review.'
        );
        System.assert(
            !serialised.contains(SecurityIpTestInputs.ALL_ALPHA_IPV6),
            'All-alpha complete address must be absent.'
        );
        String cafe9 = SecurityIpTestInputs.matrixAddresses().get('CAFE9');
        System.assert(
            !serialised.contains(cafe9),
            'Original overlong address token must be absent.'
        );
        System.assert(
            !serialised.contains(cafe9.left(cafe9.length() - 1)),
            'Complete validated alpha IPv6 prefix must be absent.'
        );
    }

    @IsTest
    static void rightAdjacencyRealDmlAndControllerFeedback() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ipsuffix');
        System.runAs(admin) {
            Security_Scan__c scan = buildScan('REQ049D-SUFFIX');
            insert scan;
            Security_Finding__c finding = buildFinding(scan.Id, null);
            String ipv6Input = 'Blocked ip:' + SecurityIpTestInputs.IPV6 + 'z';
            String ipv4Input = 'Counter ' + SecurityIpTestInputs.IPV4 + '9';
            String expected = 'Blocked ip:[redacted]z; Counter [redacted]9';
            String submitted = ipv6Input + '; ' + ipv4Input;
            finding.Review_Notes__c = submitted;
            insert finding;
            Security_Finding__c saved = [
                SELECT Review_Notes__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
            ];
            System.assertEquals(expected, saved.Review_Notes__c);
            SecurityIpTestInputs.assertAbsent(saved);
            finding.Review_Notes__c = 'Updated ' + submitted;
            update finding;
            saved = [
                SELECT Review_Notes__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
            ];
            System.assertEquals('Updated ' + expected, saved.Review_Notes__c);
            SecurityIpTestInputs.assertAbsent(saved);
            SecurityObservatoryController.FindingReviewResult changed = SecurityObservatoryController.updateFindingReview(
                finding.Id,
                'Reviewed',
                submitted,
                null
            );
            System.assertEquals(expected, changed.reviewNotes);
            System.assertEquals(
                'Finding review saved. Address-like values were removed from the review note.',
                changed.message
            );
            SecurityIpTestInputs.assertAbsent(changed);
            saved = [
                SELECT Review_Notes__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
            ];
            System.assertEquals(expected, saved.Review_Notes__c);
            SecurityIpTestInputs.assertAbsent(saved);
            SecurityObservatoryController.FindingReviewResult unchanged = SecurityObservatoryController.updateFindingReview(
                finding.Id,
                'Reviewed',
                expected,
                null
            );
            System.assertEquals(expected, unchanged.reviewNotes);
            System.assertEquals('Finding review saved.', unchanged.message);
            System.assertEquals(
                expected,
                [
                    SELECT Review_Notes__c
                    FROM Security_Finding__c
                    WHERE Id = :finding.Id
                ]
                .Review_Notes__c
            );
        }
    }

    @IsTest
    static void colonLabelReviewNoteRealDmlAndTruthfulFeedback() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ipreview');
        System.runAs(admin) {
            Security_Scan__c scan = buildScan('REQ049D-REVIEW');
            insert scan;
            Security_Finding__c finding = buildFinding(scan.Id, null);
            String submitted =
                'Blocked traffic from ip:' +
                SecurityIpTestInputs.SHORT_IPV6 +
                ' on Tuesday';
            finding.Review_Notes__c = submitted;
            insert finding;
            Security_Finding__c inserted = [
                SELECT Review_Notes__c
                FROM Security_Finding__c
                WHERE Id = :finding.Id
            ];
            System.assertEquals(
                'Blocked traffic from ip:[redacted] on Tuesday',
                inserted.Review_Notes__c
            );
            finding.Review_Notes__c = submitted;
            update finding;
            System.assert(
                ![
                        SELECT Review_Notes__c
                        FROM Security_Finding__c
                        WHERE Id = :finding.Id
                    ]
                    .Review_Notes__c.contains(SecurityIpTestInputs.SHORT_IPV6)
            );
            SecurityObservatoryController.FindingReviewResult changed = SecurityObservatoryController.updateFindingReview(
                finding.Id,
                'Reviewed',
                submitted,
                null
            );
            System.assertEquals(
                'Blocked traffic from ip:[redacted] on Tuesday',
                changed.reviewNotes
            );
            System.assertEquals(
                'Finding review saved. Address-like values were removed from the review note.',
                changed.message
            );
            System.assert(
                !JSON.serialize(changed)
                    .contains(SecurityIpTestInputs.SHORT_IPV6)
            );
            System.assertEquals(
                changed.reviewNotes,
                [
                    SELECT Review_Notes__c
                    FROM Security_Finding__c
                    WHERE Id = :finding.Id
                ]
                .Review_Notes__c
            );
            SecurityObservatoryController.FindingReviewResult unchanged = SecurityObservatoryController.updateFindingReview(
                finding.Id,
                'Reviewed',
                'Reviewed manually.',
                null
            );
            System.assertEquals('Reviewed manually.', unchanged.reviewNotes);
            System.assertEquals('Finding review saved.', unchanged.message);
        }
    }

    @IsTest
    static void forgedSbsAbcdAbcd() {
        assertForgedIdentity(0);
    }
    @IsTest
    static void forgedRegistryBeefCafe() {
        assertForgedIdentity(1);
    }
    @IsTest
    static void forgedSbsFe80One() {
        assertForgedIdentity(2);
    }
    @IsTest
    static void forgedSbs2001Db8() {
        assertForgedIdentity(3);
    }
    @IsTest
    static void forgedSbsFe80Dead() {
        assertForgedIdentity(4);
    }
    @IsTest
    static void forgedSbs2001Db8Cafe() {
        assertForgedIdentity(5);
    }

    private static void assertForgedIdentity(Integer index) {
        Map<String, Object> probe = (Map<String, Object>) ((List<Object>) SecurityIpTestInputs.behaviourMatrix()
            .get('forgeryCases'))[index];
        String registryKey = (String) probe.get('registry');
        String controlKey = (String) probe.get('control');
        String forged = registryKey + '::' + controlKey;
        String expected = (String) probe.get('expected');
        String rawIp =
            registryKey.substringAfter('_') +
            '::' +
            controlKey.substringBefore('_');
        User admin = SecurityObservatoryTestAccess.createAdminUser(
            'ipforge' + index
        );
        System.runAs(admin) {
            List<Security_SBS_Registry__c> registries = new List<Security_SBS_Registry__c>{
                new Security_SBS_Registry__c(
                    Name = registryKey,
                    Registry_Key__c = registryKey
                ),
                new Security_SBS_Registry__c(
                    Name = 'Current supported registry',
                    Registry_Key__c = 'SBS_V0_4_0_M1'
                )
            };
            Database.insert(registries, true, AccessLevel.USER_MODE);
            List<Security_SBS_Control__c> controls = new List<Security_SBS_Control__c>{
                new Security_SBS_Control__c(
                    Name = forged,
                    Registry__c = registries[0].Id,
                    Control_Key__c = controlKey,
                    Registry_Control_Key__c = forged
                )
            };
            Integer queriesBefore = Limits.getQueries();
            Database.insert(controls, true, AccessLevel.USER_MODE);
            System.assertEquals(
                0,
                Limits.getQueries() - queriesBefore,
                'Finite identity validation requires no parent SOQL.'
            );
            assertCleanIdentity(controls[0], expected, rawIp);
            // Resubmit both forged fields on update, then reparent to the supported
            // registry and back. Editable parents cannot expand the trusted domain.
            for (Integer attempt = 0; attempt < 3; attempt++) {
                controls[0].Name = forged;
                controls[0].Registry_Control_Key__c = forged;
                controls[0].Registry__c = registries[attempt == 1 ? 1 : 0].Id;
                queriesBefore = Limits.getQueries();
                Database.update(controls, true, AccessLevel.USER_MODE);
                System.assertEquals(0, Limits.getQueries() - queriesBefore);
                assertCleanIdentity(controls[0], expected, rawIp);
            }
        }
    }

    private static void assertCleanIdentity(
        Security_SBS_Control__c control,
        String expected,
        String rawIp
    ) {
        // Re-query after DML: caller-side sObject values are not persistence proof.
        Security_SBS_Control__c saved = [
            SELECT Name, Registry_Control_Key__c
            FROM Security_SBS_Control__c
            WHERE Id = :control.Id
        ];
        System.assertEquals(expected, saved.Name, 'Database re-query');
        System.assertEquals(
            expected,
            saved.Registry_Control_Key__c,
            'Database re-query'
        );
        System.assert(
            !saved.Name.contains(rawIp),
            'Complete forged IPv6 must not survive.'
        );
        System.assert(!saved.Registry_Control_Key__c.contains(rawIp));
    }

    @IsTest
    static void currentAndSyntheticIdentityDomainsStayDistinct() {
        List<Security_SBS_Registry__c> registries = new List<Security_SBS_Registry__c>();
        List<Security_SBS_Control__c> controls = new List<Security_SBS_Control__c>();
        List<Object> pairs = (List<Object>) SecurityIpTestInputs.behaviourMatrix()
            .get('machineKeyParts');
        List<String> expected = new List<String>();
        for (Object parts : pairs) {
            List<Object> pair = (List<Object>) parts;
            registries.add(
                new Security_SBS_Registry__c(
                    Name = (String) pair[0],
                    Registry_Key__c = (String) pair[0]
                )
            );
        }
        SecurityObservatoryTestAccess.insertSbsRegistries(registries);
        for (Integer i = 0; i < pairs.size(); i++) {
            List<Object> pair = (List<Object>) pairs[i];
            String value = (String) pair[0] + '::' + (String) pair[1];
            Boolean current = 'SBS_V0_4_0_M1'.equals((String) pair[0]);
            System.assertEquals(
                current,
                SecuritySbsRegistryLoadService.isCurrentSupportedControlIdentity(
                    value,
                    (String) pair[1]
                )
            );
            expected.add(
                current ? value : SecurityIpAddressSanitizer.redact(value)
            );
            controls.add(
                new Security_SBS_Control__c(
                    Name = value,
                    Registry__c = registries[i].Id,
                    Registry_Control_Key__c = value,
                    Control_Key__c = (String) pair[1],
                    Control_Title__c = value
                )
            );
        }
        Integer queriesBefore = Limits.getQueries();
        SecurityObservatoryTestAccess.insertSbsControls(controls);
        System.assertEquals(
            0,
            Limits.getQueries() - queriesBefore,
            'Bulk identity boundary adds no SOQL.'
        );
        SecurityObservatoryTestAccess.updateSbsControls(controls);
        Set<Id> controlIds = new Set<Id>();
        for (Security_SBS_Control__c control : controls) {
            controlIds.add(control.Id);
        }
        String controlQuery =
            'SELECT Name, ' +
            Security_SBS_Control__c.Registry_Control_Key__c.getDescribe()
                .getName() +
            ', ' +
            Security_SBS_Control__c.Control_Title__c.getDescribe().getName() +
            ' FROM ' +
            Security_SBS_Control__c.SObjectType.getDescribe().getName() +
            ' WHERE Id IN :controlIds';
        List<Security_SBS_Control__c> savedControls = Database.queryWithBinds(
            controlQuery,
            new Map<String, Object>{ 'controlIds' => controlIds },
            AccessLevel.SYSTEM_MODE
        );
        Map<Id, Security_SBS_Control__c> saved = new Map<Id, Security_SBS_Control__c>(
            savedControls
        );
        for (Integer i = 0; i < controls.size(); i++) {
            System.assertEquals(expected[i], saved.get(controls[i].Id).Name);
            System.assertEquals(
                expected[i],
                saved.get(controls[i].Id).Registry_Control_Key__c
            );
            System.assertEquals(
                SecurityIpAddressSanitizer.redact(expected[i]),
                saved.get(controls[i].Id).Control_Title__c,
                'Same value in arbitrary text remains strict.'
            );
        }
        String genuine = 'SBS_V0_4_0_M1' + '::' + 'SBS-ACS-004';
        System.assertEquals(
            false,
            SecuritySbsRegistryLoadService.isCurrentSupportedControlIdentity(
                genuine.toLowerCase(),
                'SBS-ACS-004'
            )
        );
        System.assertEquals(
            false,
            SecuritySbsRegistryLoadService.isCurrentSupportedControlIdentity(
                genuine,
                'sbs-acs-004'
            )
        );
        System.assertEquals(
            false,
            SecuritySbsRegistryLoadService.isCurrentSupportedControlIdentity(
                genuine,
                'SBS-ACS-999'
            )
        );
        System.assertEquals(
            false,
            SecuritySbsRegistryLoadService.isCurrentSupportedControlIdentity(
                genuine + 'x',
                'SBS-ACS-004'
            )
        );
        System.assertEquals(
            false,
            SecuritySbsRegistryLoadService.isCurrentSupportedControlIdentity(
                null,
                null
            )
        );
    }
    @IsTest
    static void allProductRecordTypesExcludeBothFamiliesOnInsertAndUpdate() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ipstore');
        System.runAs(admin) {
            Security_Scan__c scan = buildScan('REQ049D-STORAGE');
            scan.Summary__c = 'External ' + SecurityIpTestInputs.pair();
            insert scan;
            assertSaved(scan, 'Summary__c');
            Security_Asset__c asset = buildAsset(
                'External ' + SecurityIpTestInputs.pair(),
                'REQ049D-ASSET'
            );
            insert asset;
            assertSaved(asset, 'Name');
            Security_SBS_Registry__c registry = new Security_SBS_Registry__c(
                Name = 'IP guard input',
                Registry_Key__c = 'REQ049D-REGISTRY',
                Source_Label__c = 'External ' + SecurityIpTestInputs.pair()
            );
            insert registry;
            assertSaved(registry, 'Source_Label__c');
            List<SObject> records = new List<SObject>{
                scan,
                asset,
                buildMetric(scan.Id),
                buildFinding(scan.Id, asset.Id),
                buildDetail(scan.Id),
                buildSnapshot(scan.Id, asset.Id),
                buildUsage(scan.Id, asset.Id),
                buildAssetSource(asset.Id),
                new Security_Asset_Required_Role__c(
                    SecurityAsset__c = asset.Id
                ),
                new Security_Observatory_Config__c(
                    Name = 'Default',
                    DefaultEvidenceLevel__c = 'Balanced',
                    IntendedScanCadence__c = 'Monthly',
                    RetentionCompletedScans__c = 4,
                    MaxRetentionCompletedScans__c = 10
                ),
                new Security_SBS_Control__c(
                    Name = 'IP guard control',
                    Registry__c = registry.Id
                ),
                registry,
                new Security_SBS_Upload_Audit__c(),
                new Security_Source_Org__c(Name = 'IP guard source')
            };
            List<String> fields = new List<String>{
                'Summary__c',
                'Name',
                'Evidence__c',
                'Review_Notes__c',
                'Evidence__c',
                'Evidence__c',
                'Evidence__c',
                'SourceRecordName__c',
                'Notes__c',
                'ScheduledScanLastMessage__c',
                'Control_Title__c',
                'Source_Label__c',
                'Outcome_Message__c',
                'Notes__c'
            };
            for (Integer i = 0; i < records.size(); i++) {
                SObject record = records[i];
                record.put(
                    fields[i],
                    'External ' + SecurityIpTestInputs.pair()
                );
                // Deliberate input uses test DML to exercise the platform write boundary,
                // including data imports outside the controller; access tests remain separate.
                if (record.get('Id') == null)
                    insert record;
                else
                    update record;
                assertSaved(record, fields[i]);
                if (record.getSObjectType().getDescribe().isUpdateable()) {
                    record.put(
                        fields[i],
                        'Updated External ' + SecurityIpTestInputs.pair()
                    );
                    update record;
                    assertSaved(record, fields[i]);
                } else {
                    System.assertEquals(
                        Security_SBS_Upload_Audit__c.SObjectType,
                        record.getSObjectType(),
                        'Only the append-only audit may skip update sanitisation.'
                    );
                }
            }
            SecurityObservatoryController.FindingReviewResult result = SecurityObservatoryController.updateFindingReview(
                (Id) records[3].get('Id'),
                'Reviewed',
                'External ' + SecurityIpTestInputs.pair(),
                null
            );
            SecurityIpTestInputs.assertAbsent(result);
            assertSaved(records[3], 'Review_Notes__c');
        }
    }

    @IsTest
    static void bulkSanitisationPreservesSafeDataWithoutQueryOrDml() {
        List<SObject> records = new List<SObject>();
        String longContext = '';
        for (Integer i = 0; i < 32; i++)
            longContext += 'Retained scanner evidence: observed source context requires manual review; ';
        for (Integer i = 0; i < 200; i++) {
            records.add(
                new Security_Scan__c(
                    Summary__c = longContext +
                        'Blocked traffic from ip:' +
                        SecurityIpTestInputs.SHORT_IPV6 +
                        ' on Tuesday. External ' +
                        SecurityIpTestInputs.pair(),
                    CorrelationId__c = 'SAFE-' + i
                )
            );
        }
        Integer queries = Limits.getQueries();
        Integer statements = Limits.getDmlStatements();
        Integer cpuBefore = Limits.getCpuTime();
        Integer heapBefore = Limits.getHeapSize();
        SecurityIpAddressSanitizer.sanitiseRecords(records);
        System.debug(
            LoggingLevel.INFO,
            'REQ049D bulk sanitizer CPU_MS=' +
                (Limits.getCpuTime() - cpuBefore) +
                '; HEAP_BYTES_DELTA=' +
                (Limits.getHeapSize() - heapBefore)
        );
        System.assertEquals(queries, Limits.getQueries());
        System.assertEquals(statements, Limits.getDmlStatements());
        for (SObject record : records) {
            SecurityIpTestInputs.assertAbsent(record.get('Summary__c'));
            System.assert(
                !((String) record.get('Summary__c'))
                    .contains(SecurityIpTestInputs.SHORT_IPV6)
            );
            System.assert(
                ((String) record.get('Summary__c')).startsWith(longContext)
            );
        }
        System.assertEquals('SAFE-199', records[199].get('CorrelationId__c'));
        SecurityIpAddressSanitizer.sanitiseRecords(null);
        SecurityIpAddressSanitizer.sanitiseRecords(new List<SObject>{ null });
    }

    private static void assertSaved(SObject input, String testedField) {
        Id recordId = (Id) input.get('Id');
        Set<String> fields = new Set<String>(
            input.getPopulatedFieldsAsMap().keySet()
        );
        fields.add('Id');
        String queryText =
            'SELECT ' +
            String.join(new List<String>(fields), ',') +
            ' FROM ' +
            input.getSObjectType().getDescribe().getName() +
            ' WHERE Id = :recordId LIMIT 1';
        List<SObject> saved = Database.queryWithBinds(
            queryText,
            new Map<String, Object>{ 'recordId' => recordId },
            AccessLevel.SYSTEM_MODE
        );
        System.assertEquals(
            1,
            saved.size(),
            'Assert database output, never the input instance.'
        );
        SecurityIpTestInputs.assertAbsent(saved);
        System.assert(
            ((String) saved[0].get(testedField)).contains('External')
        );
        System.assert(
            ((String) saved[0].get(testedField)).contains('[redacted]')
        );
    }

    private static Security_Scan__c buildScan(String correlationId) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Queued';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now();
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        return scan;
    }

    private static Security_Asset__c buildAsset(
        String assetName,
        String assetKey
    ) {
        Security_Asset__c asset = new Security_Asset__c();
        asset.Name = assetName;
        asset.AssetKey__c = assetKey;
        asset.AssetType__c = 'Connected App';
        asset.AssetStatus__c = 'Active';
        asset.RiskLevel__c = 'Unknown';
        asset.ExternalSystem__c = 'Salesforce';
        asset.AuthenticationType__c = 'OAuth 2.0';
        asset.PubliclyExposed__c = false;
        asset.FirstSeenAt__c = System.now();
        asset.LastSeenAt__c = System.now();
        asset.LastChangedAt__c = System.now();
        asset.CurrentSnapshotHash__c = 'source-context-hash';
        return asset;
    }

    private static Security_Metric__c buildMetric(Id scanId) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = 'Connected Apps';
        metric.MetricKey__c = 'source_org.test_metric';
        metric.MetricLabel__c = 'Source Org Test Metric';
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = 1;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'Safe test metric evidence.';
        metric.Recommendation__c = 'Review manually.';
        return metric;
    }

    private static Security_Finding__c buildFinding(Id scanId, Id assetId) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = scanId;
        finding.SecurityAsset__c = assetId;
        finding.ScanDate__c = Date.today();
        finding.FindingKey__c = 'source_org.finding';
        finding.FindingFingerprint__c = 'source-org-finding-fingerprint';
        finding.Title__c = 'Source org finding';
        finding.Category__c = 'Other';
        finding.Severity__c = 'Info';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 1;
        finding.Evidence__c = 'Safe finding evidence.';
        finding.Recommendation__c = 'Review manually.';
        finding.SourceObjectApiName__c = 'Security_Source_Org__c';
        finding.SourceRecordName__c = 'Source org finding';
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        return finding;
    }

    private static Security_Scan_Detail__c buildDetail(Id scanId) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c = 'source-org-detail';
        detail.Section__c = 'Connected Apps';
        detail.MetricKey__c = 'source_org.test_metric';
        detail.DetailType__c = 'Source Org Detail';
        detail.SourceObjectApiName__c = 'Security_Source_Org__c';
        detail.SourceRecordName__c = 'Source org detail';
        detail.Status__c = 'Info';
        detail.LastObservedAt__c = System.now();
        detail.RiskLevel__c = 'Info';
        detail.SensitiveDataRedacted__c = true;
        detail.Evidence__c = 'Safe detail evidence.';
        detail.Recommendation__c = 'Review manually.';
        detail.RetainUntil__c = Date.today().addDays(365);
        return detail;
    }

    private static Security_Asset_Snapshot__c buildSnapshot(
        Id scanId,
        Id assetId
    ) {
        Security_Asset_Snapshot__c snapshot = new Security_Asset_Snapshot__c();
        snapshot.SecurityScan__c = scanId;
        snapshot.SecurityAsset__c = assetId;
        snapshot.ScanDate__c = Date.today();
        snapshot.AssetKey__c = 'SourceContext:001';
        snapshot.AssetName__c = 'Source Context Asset';
        snapshot.AssetType__c = 'Connected App';
        snapshot.AssetStatus__c = 'Active';
        snapshot.SourceObjectApiName__c = 'ConnectedApplication';
        snapshot.SourceRecordId__c = '0SO_SOURCE_CONTEXT';
        snapshot.ExternalSystem__c = 'Salesforce';
        snapshot.AuthenticationType__c = 'OAuth 2.0';
        snapshot.PubliclyExposed__c = false;
        snapshot.RiskLevel__c = 'Unknown';
        snapshot.SnapshotHash__c = 'source-context-hash';
        snapshot.DeltaStatus__c = 'New';
        snapshot.Evidence__c = 'Safe snapshot evidence.';
        return snapshot;
    }

    private static Security_Asset_Usage__c buildUsage(Id scanId, Id assetId) {
        Security_Asset_Usage__c usage = new Security_Asset_Usage__c();
        usage.SecurityScan__c = scanId;
        usage.SecurityAsset__c = assetId;
        usage.ScanDate__c = Date.today();
        usage.User__c = UserInfo.getUserId();
        usage.Username__c = UserInfo.getUserName();
        usage.UserActive__c = true;
        usage.UserFrozen__c = false;
        usage.UsageType__c = 'OAuth Token';
        usage.UsageStatus__c = 'Active';
        usage.LicenceSource__c = 'None';
        usage.LicenceName__c = 'Source Context Asset';
        usage.SourceObjectApiName__c = 'OAuthToken';
        usage.LastUsedAt__c = System.now();
        usage.UseCount__c = 1;
        usage.ExpectedForRole__c = false;
        usage.AccessMismatch__c = false;
        usage.RiskLevel__c = 'Info';
        usage.Evidence__c = 'Safe usage evidence.';
        return usage;
    }

    private static Security_Asset_Source__c buildAssetSource(Id assetId) {
        Security_Asset_Source__c source = new Security_Asset_Source__c();
        source.SecurityAsset__c = assetId;
        source.AssetSourceKey__c =
            UserInfo.getOrganizationId() + '|SourceContext|001';
        source.SourceOrgId__c = UserInfo.getOrganizationId();
        source.SourceOrgName__c = 'Test Org';
        source.SourceOrgType__c = 'Sandbox';
        source.SourceType__c = 'Connected App';
        source.SourceObjectApiName__c = 'ConnectedApplication';
        source.SourceRecordId__c = '0SO_SOURCE_CONTEXT';
        source.SourceRecordName__c = 'Source Context Asset';
        source.SourceStatus__c = 'Active';
        source.FirstSeenAt__c = System.now();
        source.LastSeenAt__c = System.now();
        source.LastChangedAt__c = System.now();
        source.SnapshotHash__c = 'source-context-hash';
        source.Evidence__c = 'Safe source evidence.';
        source.RetainUntil__c = Date.today().addDays(365);
        return source;
    }
}
