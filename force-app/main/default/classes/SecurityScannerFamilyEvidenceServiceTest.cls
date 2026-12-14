@IsTest
private class SecurityScannerFamilyEvidenceServiceTest {
    private static final List<String> REQUIRED_FAMILY_KEYS = new List<String>{
        'connected_apps',
        'oauth_tokens',
        'user_security',
        'auth_sessions',
        'login_history',
        'identity_policy_drift',
        'delegated_admin',
        'login_access',
        'health_check',
        'certificates',
        'named_credentials',
        'site_exposure',
        'api_access',
        'external_endpoints',
        'setup_audit',
        'data_exfiltration',
        'permission_risk',
        'package_licences',
        'permission_set_licences',
        'salesforce_user_licences'
    };

    @IsTest
    static void catalogueContainsAllTwentySavedScanFamilies() {
        Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue = catalogueByFamily();

        System.assertEquals(20, catalogue.size());
        for (String familyKey : REQUIRED_FAMILY_KEYS) {
            System.assert(
                catalogue.containsKey(familyKey),
                'Catalogue should include ' + familyKey
            );
            System.assertEquals(familyKey, catalogue.get(familyKey).scannerKey);
        }
    }

    @IsTest
    static void catalogueDefinesExpectedMetricKeysPerFamily() {
        Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue = catalogueByFamily();

        for (String familyKey : REQUIRED_FAMILY_KEYS) {
            System.assert(
                !catalogue.get(familyKey).expectedMetricKeys.isEmpty(),
                familyKey + ' should declare expected metric keys.'
            );
        }

        assertListContains(
            catalogue.get('connected_apps').expectedMetricKeys,
            'connected_apps.total_count'
        );
        assertListContains(
            catalogue.get('oauth_tokens').expectedMetricKeys,
            'oauth.active_token_count'
        );
        assertListContains(
            catalogue.get('auth_sessions').expectedMetricKeys,
            'sessions.inactive_user_current_session_count'
        );
        assertListContains(
            catalogue.get('external_endpoints').expectedMetricKeys,
            'external_endpoints.non_named_credential_endpoint_count'
        );
        assertListContains(
            catalogue.get('salesforce_user_licences').expectedMetricKeys,
            'salesforce_user_licences.low_available_count'
        );
        assertListContains(
            catalogue.get('delegated_admin').expectedMetricKeys,
            'delegated_admin.group_count'
        );
        System.assertEquals(
            6,
            catalogue.get('site_exposure').expectedMetricKeys.size(),
            'Site Exposure must preserve its six numeric expected metrics.'
        );
    }

    @IsTest
    static void catalogueDefinesOptionalMetricKeys() {
        Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue = catalogueByFamily();

        assertListContains(
            catalogue.get('login_history').optionalMetricKeys,
            'logins.total_attempt_count'
        );
        assertListContains(
            catalogue.get('identity_policy_drift').optionalMetricKeys,
            'identity.policy_drift_count'
        );
        assertListContains(
            catalogue.get('external_endpoints').optionalMetricKeys,
            'external_endpoints.http_endpoint_count'
        );
        assertListContains(
            catalogue.get('permission_set_licences').optionalMetricKeys,
            'permission_set_licences.low_available_count'
        );
    }

    @IsTest
    static void delegatedAdminUnsupportedDoesNotWarnButTrueFailuresDo() {
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses = new List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = new SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus();
            status.familyKey = entry.familyKey;
            status.evidenceState = entry.familyKey == 'delegated_admin'
                ? SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE
                : SecurityScannerFamilyEvidenceService.STATE_OBSERVED;
            status.safeReasonCode = entry.familyKey == 'delegated_admin'
                ? 'source_visibility_limited'
                : null;
            statuses.add(status);
        }
        SecurityScannerFamilyEvidenceService.FamilyEvidenceSummary delegatedOnlySummary = SecurityScannerFamilyEvidenceService.summariseFamilyStatuses(
            statuses,
            'Completed'
        );
        System.assertEquals(
            'Evidence returned',
            delegatedOnlySummary.evidenceHealthLabel
        );
        System.assertEquals(20, delegatedOnlySummary.totalFamilyCount);
        System.assertEquals(
            0,
            delegatedOnlySummary.attentionFamilyCount,
            'Legacy visibility evidence is counted in the 20-family plan but cannot warn by itself.'
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus delegatedError = new SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus();
        delegatedError.familyKey = 'delegated_admin';
        delegatedError.evidenceState = SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR;
        Integer delegatedIndex = 0;
        for (Integer index = 0; index < statuses.size(); index++) {
            if (statuses[index].familyKey == 'delegated_admin') {
                delegatedIndex = index;
                break;
            }
        }
        statuses[delegatedIndex] = delegatedError;
        SecurityScannerFamilyEvidenceService.FamilyEvidenceSummary delegatedErrorSummary = SecurityScannerFamilyEvidenceService.summariseFamilyStatuses(
            statuses,
            'Completed'
        );
        System.assertEquals(
            'Limited evidence',
            delegatedErrorSummary.evidenceHealthLabel,
            'A genuine Delegated Admin scanner error remains visible.'
        );
        System.assertEquals(1, delegatedErrorSummary.attentionFamilyCount);
        System.assertEquals(
            'Delegated Admin',
            SecurityScannerFamilyEvidenceService.getFamilyLabel(
                'delegated_admin'
            ),
            'Historical delegated-admin evidence keeps its display label.'
        );

        statuses[delegatedIndex]
            .evidenceState = SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED;
        statuses[delegatedIndex].safeReasonCode = 'source_not_exposed';
        statuses[0]
            .evidenceState = SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR;
        SecurityScannerFamilyEvidenceService.FamilyEvidenceSummary mixedFailureSummary = SecurityScannerFamilyEvidenceService.summariseFamilyStatuses(
            statuses,
            'Completed'
        );
        System.assertEquals(
            'Limited evidence',
            mixedFailureSummary.evidenceHealthLabel
        );
        System.assertEquals(1, mixedFailureSummary.attentionFamilyCount);
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
            statuses[delegatedIndex].evidenceState,
            'Delegated Admin availability remains represented in its own family state.'
        );
    }

    @IsTest
    static void delegatedAdminHashedRuleFindingMatchesCoverageCatalogue() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famda'
        );
        Security_Scan__c scan;
        String findingKey = 'delegated_admin.active_exposure:0123456789abcdef01234567';

        System.runAs(operatorUser) {
            scan = createScan('DELEGATED-HASHED-COVERAGE');
            Security_Finding__c finding = new Security_Finding__c();
            SecurityEvidenceType.setFindingType(
                finding,
                SecurityEvidenceType.OBSERVED
            );
            finding.SecurityScan__c = scan.Id;
            finding.ScanDate__c = Date.today();
            finding.FindingKey__c = findingKey;
            finding.FindingFingerprint__c = '0123456789abcdef0123456789abcdef';
            finding.Title__c = 'Delegated Admin coverage fixture';
            finding.Category__c = 'User';
            finding.Severity__c = 'Medium';
            finding.Status__c = 'New';
            finding.DeltaStatus__c = 'New';
            finding.RiskScore__c = 50;
            finding.Evidence__c = 'Sanitised coverage fixture.';
            finding.Recommendation__c = 'Review delegated access.';
            finding.SourceObjectApiName__c = 'DelegateGroup';
            finding.SourceRecordName__c = 'Delegated administration';
            finding.ExternalSystem__c = 'Salesforce';
            finding.ObservedAt__c = System.now();
            finding.FirstSeenAt__c = System.now();
            finding.LastSeenAt__c = System.now();
            finding.SensitiveDataRedacted__c = true;
            finding.SecurityRelevant__c = true;
            finding.RetainUntil__c = Date.today().addDays(365);
            SecurityObservatoryTestAccess.insertFindings(
                new List<Security_Finding__c>{ finding }
            );
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'delegated_admin' },
                new List<String>()
            );
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'delegated_admin'
        );
        System.assert(
            family.coverageKeys.contains(findingKey),
            'A current rule:hash finding key must match its registered family rule key.'
        );
    }

    @IsTest
    static void exactAndRuleSuffixedFindingCoverageKeysAttributePerScan() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'sl8covvw'
        );
        Security_Scan__c firstScan = createScan(
            'SLICE8-COVERAGE-FIRST',
            viewerUser.Id
        );
        Security_Scan__c secondScan = createScan(
            'SLICE8-COVERAGE-SECOND',
            viewerUser.Id
        );

        Security_Finding__c exactLoginFinding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(
            exactLoginFinding,
            SecurityEvidenceType.OBSERVED
        );
        exactLoginFinding.SecurityScan__c = firstScan.Id;
        exactLoginFinding.ScanDate__c = Date.today();
        exactLoginFinding.FindingKey__c =
            'login_access.visibility_unavailable';
        exactLoginFinding.FindingFingerprint__c =
            'slice8-login-access-exact-fingerprint';
        exactLoginFinding.Title__c = 'Login access coverage fixture';
        exactLoginFinding.Category__c = 'User';
        exactLoginFinding.Severity__c = 'Medium';
        exactLoginFinding.Status__c = 'New';
        exactLoginFinding.DeltaStatus__c = 'New';
        exactLoginFinding.RiskScore__c = 50;
        exactLoginFinding.Evidence__c = 'Sanitised coverage fixture.';
        exactLoginFinding.Recommendation__c = 'Review login access coverage.';
        exactLoginFinding.SourceObjectApiName__c = 'UserLogin';
        exactLoginFinding.SourceRecordName__c = 'Login access';
        exactLoginFinding.ExternalSystem__c = 'Salesforce';
        exactLoginFinding.ObservedAt__c = System.now();
        exactLoginFinding.FirstSeenAt__c = System.now();
        exactLoginFinding.LastSeenAt__c = System.now();
        exactLoginFinding.SensitiveDataRedacted__c = true;
        exactLoginFinding.SecurityRelevant__c = true;
        exactLoginFinding.RetainUntil__c = Date.today().addDays(365);

        List<String> findingKeys = new List<String>{
            'loginXaccess.visibility_unavailable:1',
            'login_access.visibility_unavailable_extra',
            'setup_audit.visibility_limited:0123abcd'
        };
        List<Id> findingScanIds = new List<Id>{
            firstScan.Id,
            firstScan.Id,
            secondScan.Id
        };
        List<Security_Finding__c> findings = new List<Security_Finding__c>{
            exactLoginFinding
        };
        for (Integer index = 0; index < findingKeys.size(); index++) {
            Security_Finding__c finding = exactLoginFinding.clone(
                false,
                true,
                false,
                false
            );
            finding.SecurityScan__c = findingScanIds[index];
            finding.FindingKey__c = findingKeys[index];
            finding.FindingFingerprint__c =
                'slice8-coverage-fingerprint-' + String.valueOf(index);
            finding.Title__c = 'Scanner family coverage fixture';
            findings.add(finding);
        }
        SecurityObservatoryTestAccess.insertFindings(findings);

        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses = getFamilyStatusesAsViewer(
            new Set<Id>{ firstScan.Id, secondScan.Id },
            viewerUser
        );
        Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statusesByScanAndFamily = new Map<String, SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : statuses
        ) {
            statusesByScanAndFamily.put(
                String.valueOf(status.scanId) + '|' + status.familyKey,
                status
            );
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus firstLoginAccess = statusesByScanAndFamily.get(
            String.valueOf(firstScan.Id) + '|login_access'
        );
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus firstSetupAudit = statusesByScanAndFamily.get(
            String.valueOf(firstScan.Id) + '|setup_audit'
        );
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus secondLoginAccess = statusesByScanAndFamily.get(
            String.valueOf(secondScan.Id) + '|login_access'
        );
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus secondSetupAudit = statusesByScanAndFamily.get(
            String.valueOf(secondScan.Id) + '|setup_audit'
        );

        System.assertNotEquals(null, firstLoginAccess);
        System.assertEquals(1, firstLoginAccess.coverageKeys.size());
        System.assert(
            firstLoginAccess.coverageKeys.contains(
                'login_access.visibility_unavailable'
            )
        );
        System.assertEquals(0, firstSetupAudit.coverageKeys.size());

        System.assertEquals(0, secondLoginAccess.coverageKeys.size());
        System.assertEquals(1, secondSetupAudit.coverageKeys.size());
        System.assert(
            secondSetupAudit.coverageKeys.contains(
                'setup_audit.visibility_limited:0123abcd'
            )
        );
    }

    @IsTest
    static void catalogueDefinesCoverageKeys() {
        Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue = catalogueByFamily();

        assertListContains(
            catalogue.get('connected_apps').detailCoverageKeys,
            'connected_apps.source_coverage_gap'
        );
        assertListContains(
            catalogue.get('health_check').detailCoverageKeys,
            'healthcheck.score'
        );
        assertListContains(
            catalogue.get('health_check').optionalMetricKeys,
            'healthcheck.informational_review_count'
        );
        assertListContains(
            catalogue.get('health_check').detailCoverageKeys,
            'healthcheck.informational_review_count'
        );
        assertListContains(
            catalogue.get('health_check').findingCoverageKeys,
            'healthcheck.availability'
        );
        assertListContains(
            catalogue.get('certificates').detailCoverageKeys,
            'certificate.total_count'
        );
        assertListContains(
            catalogue.get('named_credentials').detailCoverageKeys,
            'namedcredential.total_count'
        );
        assertListContains(
            catalogue.get('setup_audit').detailCoverageKeys,
            'setup_audit.coverage_check'
        );
        assertListContains(
            catalogue.get('permission_risk').findingCoverageKeys,
            'permission_risk.permission_set_source_coverage_limited'
        );
        assertListContains(
            catalogue.get('data_exfiltration').detailCoverageKeys,
            'data_exfiltration.permission_set_source_coverage_gap'
        );
        assertListContains(
            catalogue.get('site_exposure').detailCoverageKeys,
            'site.source_coverage_gap'
        );
        assertListContains(
            catalogue.get('site_exposure').detailCoverageKeys,
            'experiencecloud.source_coverage_gap'
        );
        System.assertEquals(
            false,
            catalogue.get('site_exposure')
                .expectedMetricKeys.contains('site.source_coverage_gap')
        );
        System.assertEquals(
            false,
            catalogue.get('site_exposure')
                .expectedMetricKeys.contains(
                    'experiencecloud.source_coverage_gap'
                )
        );
    }

    @IsTest
    static void catalogueDoesNotExposeClassNamesOrRawLabels() {
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            System.assertEquals(false, entry.scannerKey.contains('Scanner'));
            System.assertEquals(false, entry.scannerKey.contains(' '));
            System.assertEquals(false, entry.familyKey.contains(' '));
            System.assertEquals(entry.familyKey, entry.scannerKey);
        }
    }

    @IsTest
    static void positiveMetricRowClassifiesObserved() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'fampos'
        );
        Security_Scan__c scan = createScan('REQ039R-POSITIVE', viewerUser.Id);
        insertMetric(
            scan.Id,
            'OAuth',
            'oauth.active_token_count',
            'Active OAuth tokens',
            3
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamilyAsViewer(
            scan.Id,
            'oauth_tokens',
            viewerUser
        );
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metric = getMetric(
            family,
            'oauth.active_token_count'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
            family.evidenceState
        );
        System.assertEquals(true, family.expectedForScan);
        System.assertEquals(true, family.attemptedForScan);
        System.assertEquals(1, family.observedMetricCount);
        System.assertEquals(0, family.zeroObservedMetricCount);
        assertListContains(
            family.returnedMetricKeys,
            'oauth.active_token_count'
        );
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
            metric.evidenceState
        );
    }

    @IsTest
    static void zeroMetricRowClassifiesZeroObserved() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famzero'
        );
        Security_Scan__c scan = createScan('REQ039R-ZERO', viewerUser.Id);
        insertMetric(
            scan.Id,
            'Connected Apps',
            'connected_apps.total_count',
            'Connected Apps',
            0
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamilyAsViewer(
            scan.Id,
            'connected_apps',
            viewerUser
        );
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metric = getMetric(
            family,
            'connected_apps.total_count'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
            family.evidenceState
        );
        System.assertEquals(0, family.observedMetricCount);
        System.assertEquals(1, family.zeroObservedMetricCount);
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
            metric.evidenceState
        );
    }

    @IsTest
    static void connectedAppRequiredCoverageDerivesUnavailableSafeReason() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );
        Security_Scan__c scan;

        System.runAs(operatorUser) {
            scan = createScan('ISSUE68-CONNECTED-COVERAGE');
            insertMetric(
                scan.Id,
                'Connected Apps',
                'connected_apps.total_count',
                'Connected Apps',
                null
            );
            insertConnectedAppCoverageDetail(
                scan,
                'source_query_unavailable',
                'Safe fixed Connected Application source evidence.'
            );
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'connected_apps' },
                new List<String>()
            );
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'connected_apps'
        );
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metric = getMetric(
            family,
            'connected_apps.total_count'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
            family.evidenceState
        );
        System.assertEquals('source_query_unavailable', family.safeReasonCode);
        System.assert(
            family.coverageKeys.contains('connected_apps.source_coverage_gap')
        );
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
            metric.evidenceState
        );
    }

    @IsTest
    static void connectedAppCoverageRejectsUnallowlistedReasonText() {
        String forbiddenReason = 'RAW_' + 'EXCEPTION_MESSAGE_FRAGMENT';
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );
        Security_Scan__c scan;

        System.runAs(operatorUser) {
            scan = createScan('ISSUE68-CONNECTED-UNSAFE-REASON');
            insertConnectedAppCoverageDetail(
                scan,
                forbiddenReason,
                'Safe fixed Connected Application source evidence.'
            );
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'connected_apps' },
                new List<String>()
            );
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'connected_apps'
        );
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
            family.evidenceState
        );
        System.assertEquals('coverage_limited', family.safeReasonCode);
        assertFamilyDoesNotContain(family, new List<String>{ forbiddenReason });
    }

    @IsTest
    static void siteCoverageOutranksSuccessfulIndependentSourceMetric() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );
        Security_Scan__c scan;

        System.runAs(operatorUser) {
            scan = createScan('ISSUE69-SITE-PARTIAL');
            insertMetric(
                scan.Id,
                'Experience Cloud',
                'experiencecloud.network_count',
                'Experience Cloud Networks',
                1
            );
            insertSiteCoverageDetail(
                scan,
                'site.source_coverage_gap',
                'source_visibility_limited',
                'The Salesforce Site source was unavailable for this scan, so no Site count was observed.'
            );
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'site_exposure' },
                new List<String>()
            );
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'site_exposure'
        );
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
            family.evidenceState
        );
        System.assertEquals('source_visibility_limited', family.safeReasonCode);
        System.assertEquals(1, family.observedMetricCount);
        System.assertEquals(0, family.zeroObservedMetricCount);
        System.assert(family.coverageKeys.contains('site.source_coverage_gap'));
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
            getMetric(family, 'experiencecloud.network_count').evidenceState
        );
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
            getMetric(family, 'site.total_count').evidenceState
        );
    }

    @IsTest
    static void missingExpectedMetricWithoutAttemptContextReturnsUnknown() {
        Security_Scan__c scan = createScan('REQ039R-MISSING');

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'connected_apps'
        );
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metric = getMetric(
            family,
            'connected_apps.total_count'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
            family.evidenceState
        );
        System.assertEquals(false, family.expectedForScan);
        System.assertEquals(false, family.attemptedForScan);
        System.assertEquals(0, family.missingMetricKeys.size());
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
            metric.evidenceState
        );
        System.assertEquals(false, metric.expectedForScan);
    }

    @IsTest
    static void missingOptionalMetricDoesNotClassifyNotReturned() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famopt'
        );
        Security_Scan__c scan = createScan('REQ039R-OPTIONAL', viewerUser.Id);
        insertMetric(
            scan.Id,
            'Logins',
            'logins.failed_count',
            'Failed logins',
            4
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamilyAsViewer(
            scan.Id,
            'login_history',
            viewerUser
        );
        SecurityScannerFamilyEvidenceService.MetricEvidenceStatus optionalMetric = getMetric(
            family,
            'logins.total_attempt_count'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
            family.evidenceState
        );
        System.assertEquals(true, optionalMetric.optionalForScan);
        System.assertEquals(true, optionalMetric.expectedForScan);
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
            optionalMetric.evidenceState
        );
        System.assertEquals(
            false,
            family.missingMetricKeys.contains('logins.total_attempt_count')
        );
    }

    @IsTest
    static void freshLoginCatalogueReportsAllNineStoredMetrics() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famlogin'
        );
        Security_Scan__c scan = createScan('LOGIN-NINE-METRICS', viewerUser.Id);
        List<String> keys = new List<String>{
            'logins.total_attempt_count',
            'logins.success_count',
            'logins.failed_count',
            'logins.unique_user_count',
            'logins.users_with_failed_login_count',
            'logins.api_attempt_count',
            'logins.sso_attempt_count',
            'logins.unknown_country_count',
            'logins.legacy_tls_count'
        };
        for (String key : keys) {
            insertMetric(scan.Id, 'Logins', key, key, 1);
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamilyAsViewer(
            scan.Id,
            'login_history',
            viewerUser
        );
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
            family.evidenceState
        );
        System.assertEquals(0, family.missingMetricKeys.size());
        for (String key : keys) {
            SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metric = getMetric(
                family,
                key
            );
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.STATE_OBSERVED,
                metric.evidenceState,
                key
            );
        }
    }

    @IsTest
    static void structuredSkippedStatusClassifiesSkipped() {
        Security_Scan__c scan = createScan('REQ039R-SKIPPED');
        insertFamilyStatusDetail(
            scan.Id,
            'api_access',
            'skipped',
            'selected_scan_omitted',
            1
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'api_access'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_SKIPPED,
            family.evidenceState
        );
        System.assertEquals(false, family.expectedForScan);
        System.assertEquals(false, family.attemptedForScan);
        System.assertEquals('selected_scan_omitted', family.safeReasonCode);
    }

    @IsTest
    static void structuredScannerFailureClassifiesScannerError() {
        User operatorUser = SecurityObservatoryTestAccess.createOperatorUser(
            'famop'
        );
        Security_Scan__c scan;

        System.runAs(operatorUser) {
            scan = createScan('REQ039R-SCANNER-ERROR');
            SecurityFamilyStatusPersistService.persistForScan(
                scan.Id,
                new List<String>{ 'health_check' },
                new List<String>{ 'health_check' },
                new Map<String, String>{
                    'health_check' => 'source_visibility_limited'
                }
            );
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'health_check'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
            family.evidenceState
        );
        System.assertEquals(1, family.scannerErrorCount);
        System.assertEquals('source_visibility_limited', family.safeReasonCode);
    }

    @IsTest
    static void structuredUnsupportedReasonClassifiesUnsupported() {
        Security_Scan__c scan = createScan('REQ039R-UNSUPPORTED');
        insertFamilyStatusDetail(
            scan.Id,
            'certificates',
            'unsupported',
            'api_not_supported',
            1
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'certificates'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNSUPPORTED,
            family.evidenceState
        );
        System.assertEquals('api_not_supported', family.safeReasonCode);
    }

    @IsTest
    static void structuredUnavailableReasonClassifiesUnavailable() {
        Security_Scan__c scan = createScan('REQ039R-UNAVAILABLE');
        insertFamilyStatusDetail(
            scan.Id,
            'setup_audit',
            'unavailable',
            'source_unavailable',
            1
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'setup_audit'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
            family.evidenceState
        );
        System.assertEquals('source_unavailable', family.safeReasonCode);
    }

    @IsTest
    static void scanLevelErrorCountDoesNotIdentifyFamilyWithoutStructuredStatus() {
        Security_Scan__c scan = createScan(
            'REQ039R-SCAN-ERROR',
            3,
            0,
            'Scan summary mentions a scanner issue but is not structured status.'
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'oauth_tokens'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
            family.evidenceState
        );
        System.assertEquals(0, family.scannerErrorCount);
    }

    @IsTest
    static void summaryTextIsIgnoredForFamilyState() {
        String forbidden = 'RAW_' + 'MESSAGE_FRAGMENT';
        Security_Scan__c scan = createScan(
            'REQ039R-SUMMARY',
            0,
            0,
            'ConnectedAppScanner text ' + forbidden + ' should be ignored.'
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'connected_apps'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
            family.evidenceState
        );
        assertFamilyDoesNotContain(family, new List<String>{ forbidden });
    }

    @IsTest
    static void warningCountIsIgnoredForFamilyState() {
        Security_Scan__c scan = createScan(
            'REQ039R-WARNING',
            0,
            5,
            'Warning count should not become scanner-family truth.'
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'permission_risk'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
            family.evidenceState
        );
        System.assertEquals(0, family.scannerErrorCount);
    }

    @IsTest
    static void unknownIsDefaultFallback() {
        System.assertEquals(0, getFamilyStatusesAsViewer((Id) null).size());
        System.assertEquals(0, getFamilyStatusesAsViewer(new Set<Id>()).size());

        Security_Scan__c scan = createScan('REQ039R-UNKNOWN');
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'named_credentials'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_UNKNOWN,
            family.evidenceState
        );
        System.assertEquals('Unknown', family.evidenceStateLabel);
    }

    @IsTest
    static void rawScannerMessageIsNotExposed() {
        String forbidden = 'RAW_' + 'SCANNER_MESSAGE_FRAGMENT';
        Security_Scan__c scan = createScan('REQ039R-RAW-MSG');
        insertFamilyStatusDetail(
            scan.Id,
            'connected_apps',
            'scanner_error',
            forbidden,
            1
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'connected_apps'
        );

        System.assertEquals(
            SecurityScannerFamilyEvidenceService.STATE_SCANNER_ERROR,
            family.evidenceState
        );
        System.assertEquals(null, family.safeReasonCode);
        assertFamilyDoesNotContain(family, new List<String>{ forbidden });
    }

    @IsTest
    static void rawToolingResponseIsNotExposed() {
        String forbidden = 'RAW_' + 'TOOLING_RESPONSE_FRAGMENT';
        Security_Scan__c scan = createScan('REQ039R-RAW-TOOLING');
        insertFamilyStatusDetail(
            scan.Id,
            'health_check',
            'scanner_error',
            forbidden,
            1
        );

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'health_check'
        );

        System.assertEquals(null, family.safeReasonCode);
        assertFamilyDoesNotContain(family, new List<String>{ forbidden });
    }

    @IsTest
    static void tokensSessionsRawIpsCredentialsCertificatesPrivateKeysAndAuthHeadersAreNotExposed() {
        List<String> forbiddenFragments = new List<String>{
            'tok' + 'en_fragment',
            'sess' + 'ion_fragment',
            'raw_ip_fragment',
            'cred' + 'ential_fragment',
            'cert' + 'ificate_body_fragment',
            'private_key_fragment',
            'auth_header_fragment'
        };
        Security_Scan__c scan = createScan('REQ039R-SENSITIVE');

        for (String forbiddenFragment : forbiddenFragments) {
            insertFamilyStatusDetail(
                scan.Id,
                'named_credentials',
                'scanner_error',
                forbiddenFragment,
                1
            );
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family = getFamily(
            scan.Id,
            'named_credentials'
        );

        System.assertEquals(null, family.safeReasonCode);
        assertFamilyDoesNotContain(family, forbiddenFragments);
    }

    @IsTest
    static void stateLabelsDoNotClaimPassComplianceReleaseGateOrFullPosture() {
        Security_Scan__c scan = createScan('REQ039R-LABELS');
        insertFamilyStatusDetail(
            scan.Id,
            'setup_audit',
            'unavailable',
            'source_unavailable',
            1
        );

        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses = getFamilyStatusesAsViewer(
            scan.Id
        );
        List<String> forbidden = new List<String>{
            'Pass',
            'Compliance',
            'Partial Compliance',
            'release gate',
            'full security posture'
        };

        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : statuses
        ) {
            assertFamilyDoesNotContain(status, forbidden);
        }
    }

    @IsTest
    static void safeReasonAllowlistIsClosedAndDefensivelyCopied() {
        Set<String> expectedReasonCodes = new Set<String>{
            'metrics_observed',
            'zero_metrics_observed',
            'no_family_output',
            'selected_scan_omitted',
            'family_execution_failed',
            'source_query_failed',
            'source_query_unavailable',
            'source_not_exposed',
            'source_unavailable',
            'capacity_truncated',
            SecurityScannerFamilyEvidenceService.REASON_RETENTION_DEPTH_REACHED_BY_DESIGN,
            'source_visibility_limited',
            'permission_fields_not_discoverable',
            'permission_set_group_component_unavailable',
            'permission_set_group_component_query_unavailable',
            'permission_set_group_component_unresolved',
            'permission_set_group_name_unavailable',
            'permission_set_assignment_query_unavailable',
            'permission_set_group_assignment_query_unavailable',
            'permission_set_group_assignment_link_unavailable',
            'api_not_supported',
            'dependency_unavailable',
            'coverage_limited',
            'unsupported_org_feature',
            'unknown_state',
            'family_evidence_read_failed'
        };

        Set<String> firstCopy = SecurityScannerFamilyEvidenceService.getSafeReasonCodes();
        System.assertEquals(expectedReasonCodes, firstCopy);
        System.assertEquals(expectedReasonCodes.size(), firstCopy.size());
        System.assertEquals(
            27,
            SecurityScannerFamilyEvidenceService.REASON_FAMILY_EVIDENCE_READ_FAILED.length()
        );
        firstCopy.clear();
        System.assertEquals(
            expectedReasonCodes,
            SecurityScannerFamilyEvidenceService.getSafeReasonCodes(),
            'The public allowlist accessor must return a defensive copy.'
        );

        for (String reasonCode : expectedReasonCodes) {
            System.assertEquals(
                reasonCode,
                SecurityScannerFamilyEvidenceService.normaliseSafeReasonCode(
                    reasonCode
                )
            );
        }
        System.assertEquals(
            null,
            SecurityScannerFamilyEvidenceService.normaliseSafeReasonCode(
                'conforming_but_unapproved'
            )
        );
        System.assertEquals(
            null,
            SecurityScannerFamilyEvidenceService.normaliseSafeReasonCode(
                'malformed/reason'
            )
        );
        System.assertEquals(
            null,
            SecurityScannerFamilyEvidenceService.normaliseSafeReasonCode(
                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
            )
        );
        System.assertEquals(
            null,
            SecurityScannerFamilyEvidenceService.normaliseSafeReasonCode(
                'raw_exception_detail'
            )
        );
    }

    @IsTest
    static void familySummaryUsesCanonicalEightStatePresentationSemantics() {
        List<SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue = SecurityScannerFamilyEvidenceService.getFamilyCatalogue();
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses = new List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus>();
        Integer familyIndex = 0;
        for (
            String state : new List<String>{
                'observed',
                'zero_observed',
                'unsupported',
                'skipped',
                'scanner_error',
                'unavailable',
                'not_returned',
                'unknown'
            }
        ) {
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status = new SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus();
            status.familyKey = catalogue[familyIndex].familyKey;
            status.evidenceState = state;
            statuses.add(status);
            familyIndex++;
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceSummary summary = SecurityScannerFamilyEvidenceService.summariseFamilyStatuses(
            statuses,
            'Completed'
        );
        System.assertEquals(8, summary.totalFamilyCount);
        System.assertEquals(3, summary.usableFamilyCount);
        System.assertEquals(2, summary.caveatFamilyCount);
        System.assertEquals(3, summary.attentionFamilyCount);
        System.assertEquals('Limited evidence', summary.evidenceHealthLabel);
        System.assertEquals(
            '3 usable · 2 caveats · 3 needing attention',
            summary.familySummaryLabel
        );
        System.assertEquals(
            'Scan error',
            SecurityScannerFamilyEvidenceService.summariseFamilyStatuses(
                    statuses,
                    'Failed'
                )
                .evidenceHealthLabel
        );
        System.assertEquals(
            'Sites and Experience',
            SecurityScannerFamilyEvidenceService.getFamilyLabel('site_exposure')
        );
        System.assertEquals(
            null,
            SecurityScannerFamilyEvidenceService.getFamilyLabel('not_a_family')
        );
    }

    @IsTest
    static void statusLayerFailureDegradesEveryFamilyAcrossEveryScan() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famlyr'
        );
        Security_Scan__c firstScan = createScan(
            'ISSUE71-LAYER1-FIRST',
            viewerUser.Id
        );
        Security_Scan__c secondScan = createScan(
            'ISSUE71-LAYER1-SECOND',
            viewerUser.Id
        );
        insertMetric(
            firstScan.Id,
            'Connected Apps',
            'connected_apps.total_count',
            'Connected Apps',
            4
        );
        insertMetric(
            secondScan.Id,
            'Overview',
            'healthcheck.risk_count',
            'Health Check risk',
            0
        );
        insertFamilyStatusDetail(
            firstScan.Id,
            'connected_apps',
            'observed',
            'metrics_observed',
            0
        );

        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses;
        SecurityScannerFamilyEvidenceService.forceStatusLayerReadFailureForTest = true;
        try {
            statuses = getFamilyStatusesAsViewer(
                new Set<Id>{ firstScan.Id, secondScan.Id },
                viewerUser
            );
        } finally {
            SecurityScannerFamilyEvidenceService.forceStatusLayerReadFailureForTest = false;
        }

        System.assertEquals(40, statuses.size());
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : statuses
        ) {
            assertReadFailureStatus(status);
            System.assertEquals(0, status.returnedMetricKeys.size());
            System.assertEquals(0, status.missingMetricKeys.size());
            System.assertEquals(0, status.observedMetricCount);
            System.assertEquals(0, status.zeroObservedMetricCount);
        }
    }

    @IsTest
    static void metricLayerFailurePreservesAuthoritativeRowsAcrossScans() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famlyr'
        );
        Security_Scan__c firstScan = createScan(
            'ISSUE71-LAYER2-FIRST',
            viewerUser.Id
        );
        Security_Scan__c secondScan = createScan(
            'ISSUE71-LAYER2-SECOND',
            viewerUser.Id
        );
        insertFamilyStatusDetail(
            firstScan.Id,
            'connected_apps',
            'observed',
            'metrics_observed',
            0
        );
        insertFamilyStatusDetail(
            firstScan.Id,
            'health_check',
            'scanner_error',
            'source_visibility_limited',
            3
        );
        insertFamilyStatusDetail(
            secondScan.Id,
            'oauth_tokens',
            'unsupported',
            'api_not_supported',
            0
        );
        insertMetric(
            firstScan.Id,
            'Connected Apps',
            'connected_apps.total_count',
            'Connected Apps',
            9
        );
        insertMetric(
            secondScan.Id,
            'OAuth',
            'oauth.active_token_count',
            'OAuth grants',
            7
        );

        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses;
        SecurityScannerFamilyEvidenceService.forceMetricLayerReadFailureForTest = true;
        try {
            statuses = getFamilyStatusesAsViewer(
                new Set<Id>{ firstScan.Id, secondScan.Id },
                viewerUser
            );
        } finally {
            SecurityScannerFamilyEvidenceService.forceMetricLayerReadFailureForTest = false;
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus connectedApps = findFamily(
            statuses,
            firstScan.Id,
            'connected_apps'
        );
        System.assertEquals('observed', connectedApps.evidenceState);
        System.assertEquals(
            'scanner_family_status',
            connectedApps.evidenceCaveatCode
        );
        System.assertEquals('metrics_observed', connectedApps.safeReasonCode);
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus healthCheck = findFamily(
            statuses,
            firstScan.Id,
            'health_check'
        );
        System.assertEquals('scanner_error', healthCheck.evidenceState);
        System.assertEquals(
            'scanner_family_status',
            healthCheck.evidenceCaveatCode
        );
        System.assertEquals(
            'source_visibility_limited',
            healthCheck.safeReasonCode
        );
        System.assertEquals(3, healthCheck.scannerErrorCount);
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus oauth = findFamily(
            statuses,
            secondScan.Id,
            'oauth_tokens'
        );
        System.assertEquals('unsupported', oauth.evidenceState);
        System.assertEquals('api_not_supported', oauth.safeReasonCode);
        assertReadFailureStatus(
            findFamily(statuses, firstScan.Id, 'oauth_tokens')
        );
        assertReadFailureStatus(
            findFamily(statuses, secondScan.Id, 'connected_apps')
        );

        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : statuses
        ) {
            System.assertEquals(0, status.returnedMetricKeys.size());
            System.assertEquals(0, status.missingMetricKeys.size());
            if (
                status.safeReasonCode ==
                SecurityScannerFamilyEvidenceService.REASON_FAMILY_EVIDENCE_READ_FAILED
            ) {
                System.assertEquals('unknown', status.evidenceState);
                System.assertEquals(0, status.observedMetricCount);
                System.assertEquals(0, status.zeroObservedMetricCount);
            }
        }
    }

    @IsTest
    static void coverageLayerFailurePreservesStatusAndMetricTruth() {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famlyr'
        );
        Security_Scan__c scan = createScan('ISSUE71-LAYER3', viewerUser.Id);
        insertFamilyStatusDetail(
            scan.Id,
            'connected_apps',
            'scanner_error',
            'source_query_failed',
            2
        );
        insertMetric(
            scan.Id,
            'Connected Apps',
            'connected_apps.total_count',
            'Connected Apps',
            5
        );
        insertMetric(
            scan.Id,
            'OAuth',
            'oauth.active_token_count',
            'OAuth grants',
            3
        );
        insertMetric(
            scan.Id,
            'Overview',
            'healthcheck.risk_count',
            'Health Check risk',
            0
        );
        insertConnectedAppCoverageDetail(
            scan,
            'source_query_unavailable',
            'Safe fixed coverage evidence that must be discarded as a layer.'
        );

        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses;
        SecurityScannerFamilyEvidenceService.forceCoverageLayerReadFailureForTest = true;
        try {
            statuses = getFamilyStatusesAsViewer(
                new Set<Id>{ scan.Id },
                viewerUser
            );
        } finally {
            SecurityScannerFamilyEvidenceService.forceCoverageLayerReadFailureForTest = false;
        }

        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus connectedApps = findFamily(
            statuses,
            scan.Id,
            'connected_apps'
        );
        System.assertEquals('scanner_error', connectedApps.evidenceState);
        System.assertEquals(
            'source_query_failed',
            connectedApps.safeReasonCode
        );
        System.assertEquals(2, connectedApps.scannerErrorCount);
        System.assertEquals(
            'scanner_error',
            getMetric(connectedApps, 'connected_apps.total_count')
                .evidenceState,
            'The authoritative retained row must outrank a read metric.'
        );
        System.assertEquals(
            'observed',
            findFamily(statuses, scan.Id, 'oauth_tokens').evidenceState
        );
        System.assertEquals(
            'zero_observed',
            findFamily(statuses, scan.Id, 'health_check').evidenceState
        );
        assertReadFailureStatus(
            findFamily(statuses, scan.Id, 'named_credentials')
        );

        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : statuses
        ) {
            System.assertEquals(
                0,
                status.coverageKeys.size(),
                'A partially loaded coverage layer must be discarded.'
            );
            System.assertNotEquals('coverage_limited', status.safeReasonCode);
            if (
                status.safeReasonCode ==
                SecurityScannerFamilyEvidenceService.REASON_FAMILY_EVIDENCE_READ_FAILED
            ) {
                System.assertEquals('unknown', status.evidenceState);
                System.assertEquals(0, status.observedMetricCount);
                System.assertEquals(0, status.zeroObservedMetricCount);
            }
        }
    }

    private static Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogueByFamily() {
        Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry> catalogue = new Map<String, SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            catalogue.put(entry.familyKey, entry);
        }
        return catalogue;
    }

    private static SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus findFamily(
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses,
        Id scanId,
        String familyKey
    ) {
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : statuses
        ) {
            if (status.scanId == scanId && status.familyKey == familyKey) {
                return status;
            }
        }
        System.assert(
            false,
            'Expected family status for scan and family ' + familyKey
        );
        return null;
    }

    private static void assertReadFailureStatus(
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status
    ) {
        System.assertNotEquals(null, status);
        System.assertEquals('unknown', status.evidenceState);
        System.assertEquals('state_unknown', status.evidenceCaveatCode);
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.REASON_FAMILY_EVIDENCE_READ_FAILED,
            status.safeReasonCode
        );
        System.assertEquals(true, status.expectedForScan);
        System.assertEquals(true, status.attemptedForScan);
        System.assertEquals(0, status.missingMetricKeys.size());
        for (
            SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metricStatus : status.metricStatuses
        ) {
            System.assertEquals('unknown', metricStatus.evidenceState);
            System.assertEquals(
                SecurityScannerFamilyEvidenceService.REASON_FAMILY_EVIDENCE_READ_FAILED,
                metricStatus.safeReasonCode
            );
        }
    }

    private static SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus getFamily(
        Id scanId,
        String familyKey
    ) {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famget'
        );
        return getFamilyAsViewer(scanId, familyKey, viewerUser);
    }

    private static SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus getFamilyAsViewer(
        Id scanId,
        String familyKey,
        User viewerUser
    ) {
        for (
            SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus status : getFamilyStatusesAsViewer(
                scanId,
                viewerUser
            )
        ) {
            if (status.familyKey == familyKey) {
                return status;
            }
        }
        System.assert(false, 'Expected family status for ' + familyKey);
        return null;
    }

    private static List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> getFamilyStatusesAsViewer(
        Id scanId
    ) {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famview'
        );
        return getFamilyStatusesAsViewer(scanId, viewerUser);
    }

    private static List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> getFamilyStatusesAsViewer(
        Id scanId,
        User viewerUser
    ) {
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses;

        System.runAs(viewerUser) {
            statuses = SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scanId
            );
        }

        return statuses;
    }

    private static List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> getFamilyStatusesAsViewer(
        Set<Id> scanIds
    ) {
        User viewerUser = SecurityObservatoryTestAccess.createViewerUser(
            'famset'
        );
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses;

        System.runAs(viewerUser) {
            statuses = SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scanIds
            );
        }

        return statuses;
    }

    private static List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> getFamilyStatusesAsViewer(
        Set<Id> scanIds,
        User viewerUser
    ) {
        List<SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus> statuses;

        System.runAs(viewerUser) {
            statuses = SecurityScannerFamilyEvidenceService.getFamilyStatuses(
                scanIds
            );
        }

        return statuses;
    }

    private static SecurityScannerFamilyEvidenceService.MetricEvidenceStatus getMetric(
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family,
        String metricKey
    ) {
        for (
            SecurityScannerFamilyEvidenceService.MetricEvidenceStatus status : family.metricStatuses
        ) {
            if (status.metricKey == metricKey) {
                return status;
            }
        }
        System.assert(false, 'Expected metric status for ' + metricKey);
        return null;
    }

    private static void assertListContains(
        List<String> values,
        String expected
    ) {
        System.assert(
            values.contains(expected),
            'Expected list to contain ' + expected
        );
    }

    private static void assertFamilyDoesNotContain(
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family,
        List<String> forbiddenFragments
    ) {
        String flattened = flattenFamily(family);
        for (String forbiddenFragment : forbiddenFragments) {
            System.assertEquals(
                false,
                flattened.contains(forbiddenFragment),
                'DTO output should not expose ' + forbiddenFragment
            );
        }
    }

    private static String flattenFamily(
        SecurityScannerFamilyEvidenceService.FamilyEvidenceStatus family
    ) {
        List<String> values = new List<String>{
            family.familyKey,
            family.scannerKey,
            family.evidenceState,
            family.evidenceStateLabel,
            family.evidenceCaveatCode,
            family.safeReasonCode
        };
        values.addAll(family.expectedMetricKeys);
        values.addAll(family.returnedMetricKeys);
        values.addAll(family.missingMetricKeys);
        values.addAll(family.optionalMetricKeys);
        values.addAll(family.detailCoverageKeys);
        values.addAll(family.findingCoverageKeys);
        values.addAll(family.coverageKeys);
        for (
            SecurityScannerFamilyEvidenceService.MetricEvidenceStatus metric : family.metricStatuses
        ) {
            values.add(metric.familyKey);
            values.add(metric.metricKey);
            values.add(metric.evidenceState);
            values.add(metric.evidenceStateLabel);
            values.add(metric.evidenceCaveatCode);
            values.add(metric.safeReasonCode);
        }

        List<String> nonNullValues = new List<String>();
        for (String value : values) {
            if (value != null) {
                nonNullValues.add(value);
            }
        }
        return String.join(nonNullValues, '|');
    }

    private static Security_Scan__c createScan(String correlationId) {
        return createScan(correlationId, 0, 0, 'REQ-039R test scan.');
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Id ownerId
    ) {
        Security_Scan__c scan = buildScan(
            correlationId,
            0,
            0,
            'REQ-039R test scan.'
        );
        scan.OwnerId = ownerId;
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c createScan(
        String correlationId,
        Integer errorCount,
        Integer warningCount,
        String summary
    ) {
        Security_Scan__c scan = buildScan(
            correlationId,
            errorCount,
            warningCount,
            summary
        );
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Security_Scan__c buildScan(
        String correlationId,
        Integer errorCount,
        Integer warningCount,
        String summary
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Completed';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(-1);
        scan.CompletedAt__c = System.now();
        scan.DurationMilliseconds__c = 1000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = errorCount;
        scan.WarningCount__c = warningCount;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = summary;
        scan.RetainUntil__c = Date.today().addDays(365);
        return scan;
    }

    private static void insertMetric(
        Id scanId,
        String section,
        String metricKey,
        String metricLabel,
        Decimal numberValue
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scanId;
        metric.ScanDate__c = Date.today();
        metric.Section__c = section;
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = metricLabel;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = numberValue;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'REQ-039R test metric evidence.';
        metric.Recommendation__c = 'Review manually.';
        SecurityObservatoryTestAccess.insertRecord(metric);
    }

    private static void insertFamilyStatusDetail(
        Id scanId,
        String familyKey,
        String status,
        String reasonCode,
        Decimal countValue
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanId;
        detail.DetailKey__c =
            'scanner-family-status-' +
            familyKey +
            '-' +
            String.valueOf(Crypto.getRandomInteger()).replace('-', 'n');
        detail.Section__c = 'Scanner Family Evidence';
        detail.MetricKey__c = 'scanner_family.' + familyKey + '.status';
        detail.DetailType__c = SecurityScannerFamilyEvidenceService.FAMILY_STATUS_DETAIL_TYPE;
        detail.Status__c = status;
        detail.ApiType__c = reasonCode;
        detail.Count__c = countValue;
        detail.RiskLevel__c = 'Info';
        detail.Evidence__c = 'Safe scanner-family status test detail.';
        detail.Recommendation__c = 'Review manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.LastObservedAt__c = System.now();
        detail.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void insertConnectedAppCoverageDetail(
        Security_Scan__c scan,
        String reasonCode,
        String evidence
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c =
            'connected-app-coverage-' +
            String.valueOf(Crypto.getRandomInteger()).replace('-', 'n');
        detail.Section__c = 'Connected Apps';
        detail.MetricKey__c = 'connected_apps.source_coverage_gap';
        detail.DetailType__c = 'Source Coverage Check';
        detail.Status__c = 'unavailable';
        detail.ApiType__c = reasonCode;
        detail.Count__c = 1;
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c = evidence;
        detail.Recommendation__c = 'Review source prerequisites manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scan.RetainUntil__c;
        detail.Source_Org__c = scan.Source_Org__c;
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void insertSiteCoverageDetail(
        Security_Scan__c scan,
        String metricKey,
        String reasonCode,
        String evidence
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c =
            'site-coverage-' +
            String.valueOf(Crypto.getRandomInteger()).replace('-', 'n');
        detail.Section__c = 'Sites';
        detail.MetricKey__c = metricKey;
        detail.DetailType__c = 'Source Coverage Check';
        detail.Status__c = 'unavailable';
        detail.ApiType__c = reasonCode;
        detail.Count__c = 1;
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c = evidence;
        detail.Recommendation__c = 'Review source prerequisites manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scan.RetainUntil__c;
        detail.Source_Org__c = scan.Source_Org__c;
        SecurityObservatoryTestAccess.insertRecord(detail);
    }
}
