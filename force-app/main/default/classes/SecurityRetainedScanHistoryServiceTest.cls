@IsTest
private class SecurityRetainedScanHistoryServiceTest {
    @IsTest
    static void historyIsNewestFirstSourceScopedReadOnlyAndDisplaySafe() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histadm'
        );
        System.runAs(adminUser) {
            Security_Source_Org__c localSourceOrg = SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg();
            String localOrgId = UserInfo.getOrganizationId();
            String remoteOrgId =
                localOrgId.substring(0, localOrgId.length() - 1) +
                (localOrgId.endsWith('Z') ? 'Y' : 'Z');
            Security_Source_Org__c remoteSourceOrg = SecurityObservatoryTestAccess.createSourceOrg(
                remoteOrgId,
                'Other source org',
                false
            );
            Security_Scan__c olderScan = createScan(
                localSourceOrg,
                'Completed',
                'TopIssues',
                -30
            );
            Security_Scan__c newerScan = createScan(
                localSourceOrg,
                'Completed',
                'Balanced',
                -5
            );
            Security_Scan__c remoteScan = createScan(
                remoteSourceOrg,
                'Completed',
                'Everything',
                0
            );
            Security_Scan__c runningScan = createScan(
                localSourceOrg,
                'Running',
                'Everything',
                1
            );

            insertAllFamilyStatuses(olderScan, false);
            insertAllFamilyStatuses(newerScan, true);
            insertAllFamilyStatuses(remoteScan, false);
            insertSiteMetrics(newerScan, 0);
            insertPrincipalUnauthenticatedDiagnostic(newerScan);

            Set<Id> completedScanIds = new Set<Id>{
                olderScan.Id,
                newerScan.Id,
                remoteScan.Id
            };
            Map<Id, Security_Scan__c> persistedScansById = new Map<Id, Security_Scan__c>(
                [
                    SELECT Id, Name, StartedAt__c
                    FROM Security_Scan__c
                    WHERE Id IN :completedScanIds
                ]
            );
            Security_Scan__c olderPersisted = persistedScansById.get(
                olderScan.Id
            );
            Security_Scan__c newerPersisted = persistedScansById.get(
                newerScan.Id
            );
            Security_Scan__c remotePersisted = persistedScansById.get(
                remoteScan.Id
            );
            System.assert(
                newerPersisted.StartedAt__c > olderPersisted.StartedAt__c,
                'The fixture must persist a later ordering timestamp for the newer scan.'
            );

            Integer dmlBefore;
            Integer calloutsBefore;
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response;
            Test.startTest();
            dmlBefore = Limits.getDmlStatements();
            calloutsBefore = Limits.getCallouts();
            response = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            System.assertEquals(dmlBefore, Limits.getDmlStatements());
            System.assertEquals(calloutsBefore, Limits.getCallouts());
            Test.stopTest();

            System.assertEquals(2, response.scans.size());
            System.assertEquals(
                newerPersisted.Name,
                response.scans[0].scanNumber,
                'History must be newest first.'
            );
            System.assertEquals(
                olderPersisted.Name,
                response.scans[1].scanNumber
            );
            Set<String> returnedScanNumbers = new Set<String>();
            for (
                SecurityRetainedScanHistoryService.RetainedScanRow row : response.scans
            ) {
                returnedScanNumbers.add(row.scanNumber);
            }
            System.assertEquals(
                false,
                returnedScanNumbers.contains(remotePersisted.Name),
                'History must exclude retained scans from another source org.'
            );
            System.assertEquals(
                'Core posture',
                response.scans[0].evidenceLevel
            );
            System.assertEquals('Completed', response.scans[0].execution);
            System.assertEquals(
                'Limited evidence',
                response.scans[0].evidenceHealth
            );
            System.assertEquals(
                '15 usable · 2 caveats · 3 needing attention',
                response.scans[0].familySummary
            );
            System.assertEquals(20, response.scans[0].families.size());
            System.assertEquals(
                'Evidence returned',
                response.scans[1].evidenceHealth,
                'Other returned family evidence remains usable alongside zero-valued Delegated Admin metrics.'
            );
            System.assertEquals(
                '20 usable · 0 caveats · 0 needing attention',
                response.scans[1].familySummary
            );
            System.assertEquals(20, response.scans[1].families.size());
            for (
                SecurityRetainedScanHistoryService.FamilyExplanation family : response.scans[1]
                    .families
            ) {
                System.assertEquals(
                    family.familyLabel == 'Delegated Admin'
                        ? 'Zero observed'
                        : 'Evidence returned',
                    family.result
                );
                System.assertEquals('normal', family.presentationGroup);
            }
            System.assertEquals(
                'Zero observed',
                explanationsByLabel(response.scans[1].families)
                    .get('Delegated Admin')
                    .result,
                'A successful empty Delegated Admin result remains explicitly zero observed in retained history.'
            );

            List<SecurityRetainedScanHistoryService.FamilyExplanation> families = response.scans[0]
                .families;
            for (Integer index = 0; index < 3; index++) {
                System.assertEquals(
                    'attention',
                    families[index].presentationGroup
                );
            }
            for (Integer index = 3; index < 5; index++) {
                System.assertEquals(
                    'caveat',
                    families[index].presentationGroup
                );
            }
            for (Integer index = 5; index < families.size(); index++) {
                System.assertEquals(
                    'normal',
                    families[index].presentationGroup
                );
            }

            Map<String, SecurityRetainedScanHistoryService.FamilyExplanation> familiesByLabel = new Map<String, SecurityRetainedScanHistoryService.FamilyExplanation>();
            for (
                SecurityRetainedScanHistoryService.FamilyExplanation family : families
            ) {
                familiesByLabel.put(family.familyLabel, family);
            }
            System.assertEquals(
                'Evidence returned',
                familiesByLabel.get('Connected Apps').result
            );
            System.assertEquals(
                'Review the retained family evidence and any findings that need attention.',
                familiesByLabel.get('Connected Apps').nextAction
            );
            System.assertEquals(
                'Zero observed',
                familiesByLabel.get('OAuth Tokens').result
            );
            System.assertEquals(
                'No scanner action is required; validate manually if org context suggests evidence should exist.',
                familiesByLabel.get('OAuth Tokens').nextAction
            );
            System.assertEquals(
                'Not run',
                familiesByLabel.get('Auth Sessions').result
            );
            System.assertEquals(
                'Run a complete scan if this family must be assessed.',
                familiesByLabel.get('Auth Sessions').nextAction
            );
            System.assertEquals(
                'Scanner issue',
                familiesByLabel.get('Login History').result
            );
            System.assertEquals(
                'Review source prerequisites and run a new complete scan.',
                familiesByLabel.get('Login History').nextAction
            );
            System.assertEquals(
                'Not assessed',
                familiesByLabel.get('Identity Policy Drift').result
            );
            System.assertEquals(
                'Verify least-privilege source access and run a new complete scan.',
                familiesByLabel.get('Identity Policy Drift').nextAction
            );
            System.assertEquals(
                'Not assessed',
                familiesByLabel.get('Login Access').result
            );
            System.assertEquals(
                'Run a current complete scan before relying on this evidence area.',
                familiesByLabel.get('Login Access').nextAction
            );
            System.assertEquals(
                'Evidence returned with caveat',
                familiesByLabel.get('Sites and Experience').result
            );
            System.assertEquals(
                'Salesforce Sites were assessed and zero Sites were observed. Salesforce did not expose the Experience Cloud Network source to this Apex runtime at scan time.',
                familiesByLabel.get('Sites and Experience').why
            );
            System.assertEquals(
                'No scanner action is required. Review feature availability in Salesforce Setup if this source is expected.',
                familiesByLabel.get('Sites and Experience').nextAction
            );
            System.assertEquals(
                'The Observatory self-callout was not authenticated during this scan.',
                familiesByLabel.get('Named Credentials').why
            );

            String serialised = JSON.serialize(response);
            System.assertEquals(
                false,
                serialised.contains(String.valueOf(newerScan.Id))
            );
            System.assertEquals(
                false,
                serialised.contains(String.valueOf(remoteScan.Id))
            );
            System.assertEquals(
                false,
                serialised.contains(String.valueOf(runningScan.Id)),
                'Active scans are not retained history.'
            );
            System.assertEquals(false, serialised.contains('safeReasonCode'));
            System.assertEquals(false, serialised.contains('familyKey'));
            System.assertEquals(
                false,
                serialised.contains('source_not_exposed')
            );
            System.assertEquals(
                false,
                serialised.contains('PrincipalUnauthenticated')
            );
            System.assertEquals(false, serialised.contains('401'));
            System.assertEquals(
                false,
                serialised.toLowerCase().contains('token=')
            );
            System.assertEquals(
                false,
                serialised.toLowerCase().contains('sessionid')
            );
        }
    }

    @IsTest
    static void zeroSiteAndExperienceInventoryExplainsBothObservedZeros() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histzero'
        );
        System.runAs(adminUser) {
            Security_Scan__c zeroScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed',
                'TopIssues',
                -1
            );
            insertSiteFamilyStatuses(
                zeroScan,
                'zero_observed',
                'zero_metrics_observed'
            );
            insertSiteMetrics(zeroScan, 0);
            insertExperienceCloudMetrics(zeroScan, 0);

            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();

            System.assertEquals(1, response.scans.size());
            SecurityRetainedScanHistoryService.FamilyExplanation siteFamily = explanationsByLabel(
                    response.scans[0].families
                )
                .get('Sites and Experience');
            System.assertEquals('Zero observed', siteFamily.result);
            System.assertEquals('normal', siteFamily.presentationGroup);
            System.assertEquals(
                'Salesforce Sites were assessed and zero Sites were observed. Experience Cloud site inventory also returned zero sites.',
                siteFamily.why
            );
            System.assertEquals(
                false,
                siteFamily.why.contains('source not exposed')
            );
        }
    }

    @IsTest
    static void usableWithCaveatKeepsObservedSiteAndNetworkGapDistinct() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histcav'
        );
        System.runAs(adminUser) {
            Security_Scan__c caveatScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed',
                'TopIssues',
                -1
            );
            insertUsableWithCaveatFamilyStatuses(caveatScan);
            insertSiteMetrics(caveatScan, 1);

            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();

            System.assertEquals(1, response.scans.size());
            System.assertEquals('Top issues', response.scans[0].evidenceLevel);
            System.assertEquals('Completed', response.scans[0].execution);
            System.assertEquals(
                'Usable with caveats',
                response.scans[0].evidenceHealth
            );
            System.assertEquals(
                '19 usable · 1 caveat · 0 needing attention',
                response.scans[0].familySummary
            );

            Map<String, SecurityRetainedScanHistoryService.FamilyExplanation> familiesByLabel = explanationsByLabel(
                response.scans[0].families
            );
            SecurityRetainedScanHistoryService.FamilyExplanation siteFamily = familiesByLabel.get(
                'Sites and Experience'
            );
            System.assertEquals(
                'Evidence returned with caveat',
                siteFamily.result
            );
            System.assertEquals('caveat', siteFamily.presentationGroup);
            System.assertEquals(
                'Salesforce Sites were assessed and evidence was returned. Salesforce did not expose the Experience Cloud Network source to this Apex runtime at scan time.',
                siteFamily.why
            );
            System.assertEquals(
                false,
                siteFamily.why.contains('zero Sites were observed')
            );
            System.assertEquals(
                'No scanner action is required. Review feature availability in Salesforce Setup if this source is expected.',
                siteFamily.nextAction
            );
            System.assertEquals(
                'Evidence returned',
                familiesByLabel.get('Connected Apps').result
            );
        }
    }

    @IsTest
    static void historicalSiteEvidenceWithoutTotalUsesGenericCaveatCopy() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histhist'
        );
        System.runAs(adminUser) {
            Security_Scan__c historicalScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed',
                'TopIssues',
                -1
            );
            insertSiteFamilyStatuses(
                historicalScan,
                'unsupported',
                'source_not_exposed'
            );
            insertSiteMetric(historicalScan, 'site.active_count', 1);

            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();

            System.assertEquals(1, response.scans.size());
            System.assertEquals(
                'Usable with caveats',
                response.scans[0].evidenceHealth
            );
            SecurityRetainedScanHistoryService.FamilyExplanation siteFamily = explanationsByLabel(
                    response.scans[0].families
                )
                .get('Sites and Experience');
            System.assertEquals(
                'Evidence returned with caveat',
                siteFamily.result
            );
            System.assertEquals('caveat', siteFamily.presentationGroup);
            System.assertEquals(
                'Salesforce Sites were assessed and retained evidence. Salesforce did not expose the Experience Cloud Network source to this Apex runtime at scan time.',
                siteFamily.why
            );
            System.assertEquals(
                false,
                siteFamily.why.contains('zero Sites were observed')
            );
        }
    }

    @IsTest
    static void unavailableSiteSourceRemainsLimitedAndNotAssessed() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histunav'
        );
        System.runAs(adminUser) {
            Security_Scan__c unavailableScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed',
                'TopIssues',
                -1
            );
            insertSiteFamilyStatuses(
                unavailableScan,
                'unavailable',
                'source_query_failed'
            );

            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();

            System.assertEquals(1, response.scans.size());
            System.assertEquals(
                'Limited evidence',
                response.scans[0].evidenceHealth
            );
            System.assertEquals(
                '19 usable · 0 caveats · 1 needing attention',
                response.scans[0].familySummary
            );
            SecurityRetainedScanHistoryService.FamilyExplanation siteFamily = explanationsByLabel(
                    response.scans[0].families
                )
                .get('Sites and Experience');
            System.assertEquals('Not assessed', siteFamily.result);
            System.assertEquals('attention', siteFamily.presentationGroup);
            System.assertEquals(
                'A required read-only source was unavailable for this family.',
                siteFamily.why
            );
        }
    }

    @IsTest
    static void sourceVisibilitySuccessfulZeroUsesNeutralProvenance() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histlim'
        );
        System.runAs(adminUser) {
            Security_Scan__c limitedScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed',
                'TopIssues',
                -1
            );
            insertSiteFamilyStatuses(
                limitedScan,
                SecurityScannerFamilyEvidenceService.STATE_ZERO_OBSERVED,
                'source_visibility_limited'
            );
            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse limitedResponse = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();
            SecurityRetainedScanHistoryService.FamilyExplanation limitedSite = explanationsByLabel(
                    limitedResponse.scans[0].families
                )
                .get('Sites and Experience');
            System.assertEquals('Zero observed', limitedSite.result);
            System.assertEquals('normal', limitedSite.presentationGroup);
            System.assertEquals(
                'The scanner completed successfully and observed zero matching records. Scope: records visible to the scanning user.',
                limitedSite.why
            );
            System.assertEquals(
                'No scanner action is required; validate manually if org context suggests evidence should exist.',
                limitedSite.nextAction
            );
        }
    }

    @IsTest
    static void sourceVisibilityObservedUsesNeutralProvenance() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histobs'
        );
        System.runAs(adminUser) {
            Security_Scan__c scan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed',
                'TopIssues',
                -1
            );
            insertSiteFamilyStatuses(
                scan,
                'observed',
                'source_visibility_limited'
            );
            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();
            SecurityRetainedScanHistoryService.FamilyExplanation site = explanationsByLabel(
                    response.scans[0].families
                )
                .get('Sites and Experience');
            System.assertEquals('Evidence returned', site.result);
            System.assertEquals('normal', site.presentationGroup);
            System.assertEquals(
                'The scanner returned evidence successfully. Scope: records visible to the scanning user.',
                site.why
            );
        }
    }

    @IsTest
    static void sourceVisibilityScannerErrorStillNeedsAttention() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histerr'
        );
        System.runAs(adminUser) {
            Security_Scan__c scan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed With Warnings',
                'TopIssues',
                -1
            );
            insertSiteFamilyStatuses(
                scan,
                'scanner_error',
                'source_visibility_limited'
            );
            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();
            SecurityRetainedScanHistoryService.FamilyExplanation site = explanationsByLabel(
                    response.scans[0].families
                )
                .get('Sites and Experience');
            System.assertEquals('Scanner issue', site.result);
            System.assertEquals('attention', site.presentationGroup);
            System.assertEquals(
                'The scanner did not complete this family successfully.',
                site.why
            );
            System.assertEquals(
                'Review source prerequisites and run a new complete scan.',
                site.nextAction
            );
        }
    }

    @IsTest
    static void capacityTruncationIsNotPresentedAsUnavailableSourceOrZero() {
        User capacityUser = SecurityObservatoryTestAccess.createAdminUser('histcap');
        System.runAs(capacityUser) {
            Security_Scan__c capacityScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed With Warnings',
                'TopIssues',
                -1
            );
            insertSiteFamilyStatuses(
                capacityScan,
                SecurityScannerFamilyEvidenceService.STATE_UNAVAILABLE,
                'capacity_truncated'
            );
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse capacityResponse = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            SecurityRetainedScanHistoryService.FamilyExplanation capacitySite = explanationsByLabel(
                    capacityResponse.scans[0].families
                )
                .get('Sites and Experience');
            System.assertEquals('Not assessed', capacitySite.result);
            System.assertEquals('attention', capacitySite.presentationGroup);
            System.assert(capacitySite.why.contains('exceeded this scan’s safe read capacity'));
            System.assert(!capacitySite.why.contains('source was unavailable'));
        }
    }

    @IsTest
    static void missingLegacyFamilyEvidenceFailsClosedAndStaysDisplaySafe() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histleg'
        );
        System.runAs(adminUser) {
            Security_Scan__c legacyScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed',
                null,
                -1
            );

            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse response = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();

            System.assertEquals(1, response.scans.size());
            System.assertEquals(
                'Not recorded',
                response.scans[0].evidenceLevel
            );
            System.assertEquals(
                'Limited evidence',
                response.scans[0].evidenceHealth
            );
            System.assertEquals(
                '1 usable · 0 caveats · 19 needing attention',
                response.scans[0].familySummary
            );
            System.assertEquals(19, response.scans[0].families.size());
            for (
                SecurityRetainedScanHistoryService.FamilyExplanation family : response.scans[0]
                    .families
            ) {
                System.assertEquals('Not assessed', family.result);
                System.assertEquals(
                    'attention',
                    family.presentationGroup
                );
                System.assertEquals(
                    'No structured retained state could be reconstructed safely for this family.',
                    family.why
                );
                System.assertEquals(
                    'Run a current complete scan before relying on this evidence area.',
                    family.nextAction
                );
            }

            String serialised = JSON.serialize(response);
            System.assertEquals(
                false,
                serialised.contains(String.valueOf(legacyScan.Id))
            );
            System.assertEquals(false, serialised.contains('safeReasonCode'));
            System.assertEquals(false, serialised.contains('familyKey'));
            System.assertEquals(
                false,
                serialised.toLowerCase().contains('sessionid')
            );
            System.assertEquals(
                false,
                serialised.toLowerCase().contains('token=')
            );
        }
    }

    @IsTest
    static void failedAndEmptyHistoryStatesStayTruthful() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'histadm'
        );
        System.runAs(adminUser) {
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse emptyResponse = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            System.assertEquals(0, emptyResponse.scans.size());

            Security_Scan__c failedScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Failed',
                'Everything',
                -1
            );
            Security_Scan__c warningScan = createScan(
                SecurityObservatoryTestAccess.getOrCreateLocalSourceOrg(),
                'Completed With Warnings',
                'Balanced',
                -2
            );
            insertAllFamilyStatuses(failedScan, false);
            insertAllFamilyStatuses(warningScan, false);

            Test.startTest();
            SecurityRetainedScanHistoryService.RetainedScanHistoryResponse failedResponse = SecurityRetainedScanHistoryService.getRetainedScanHistory();
            Test.stopTest();

            System.assertEquals(2, failedResponse.scans.size());
            System.assertEquals('Failed', failedResponse.scans[0].execution);
            System.assertEquals(
                'Scan error',
                failedResponse.scans[0].evidenceHealth
            );
            System.assertEquals(
                'Everything',
                failedResponse.scans[0].evidenceLevel
            );
            System.assertEquals(
                'Completed with warnings',
                failedResponse.scans[1].execution
            );
        }
    }

    private static Security_Scan__c createScan(
        Security_Source_Org__c sourceOrg,
        String status,
        String evidenceLevel,
        Integer minutesOffset
    ) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = status;
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now().addMinutes(minutesOffset);
        scan.CompletedAt__c = scan.StartedAt__c.addMinutes(1);
        scan.DurationMilliseconds__c = 60000;
        scan.TotalFindings__c = 0;
        scan.ErrorCount__c = status == 'Failed' ? 1 : 0;
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.Source_Org__c = sourceOrg.Id;
        scan.SourceOrgId__c = sourceOrg.Org_Id__c;
        scan.SourceOrgName__c = sourceOrg.Name;
        scan.CorrelationId__c = EncodingUtil.convertToHex(
                Crypto.generateDigest(
                    'SHA-256',
                    Blob.valueOf(
                        sourceOrg.Org_Id__c +
                            '|' +
                            String.valueOf(minutesOffset) +
                            '|' +
                            status
                    )
                )
            )
            .left(32);
        scan.Summary__c = 'Safe retained history test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        scan.EffectiveEvidenceLevel__c = evidenceLevel;
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static void insertAllFamilyStatuses(
        Security_Scan__c scan,
        Boolean exerciseAllStates
    ) {
        Map<String, String> statesByFamily = new Map<String, String>{
            'connected_apps' => 'observed',
            'oauth_tokens' => 'zero_observed',
            'site_exposure' => 'unsupported',
            'auth_sessions' => 'skipped',
            'login_history' => 'scanner_error',
            'identity_policy_drift' => 'unavailable',
            'delegated_admin' => 'not_returned',
            'login_access' => 'unknown'
        };
        Map<String, String> reasonsByFamily = new Map<String, String>{
            'connected_apps' => 'metrics_observed',
            'oauth_tokens' => 'zero_metrics_observed',
            'site_exposure' => 'source_not_exposed',
            'auth_sessions' => 'selected_scan_omitted',
            'login_history' => 'family_execution_failed',
            'identity_policy_drift' => 'source_query_failed',
            'delegated_admin' => 'no_family_output',
            'login_access' => 'unknown_state'
        };
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            Boolean delegatedAdmin = entry.familyKey == 'delegated_admin';
            String state = exerciseAllStates == true &&
                statesByFamily.containsKey(entry.familyKey)
                ? statesByFamily.get(entry.familyKey)
                : delegatedAdmin ? 'zero_observed' : 'observed';
            String reason = exerciseAllStates == true &&
                reasonsByFamily.containsKey(entry.familyKey)
                ? reasonsByFamily.get(entry.familyKey)
                : delegatedAdmin ? 'zero_metrics_observed' : 'metrics_observed';
            details.add(
                buildFamilyStatusDetail(scan, entry.familyKey, state, reason)
            );
        }
        SecurityObservatoryTestAccess.insertDetails(details);
        if (exerciseAllStates != true) {
            insertDelegatedAdminZeroMetrics(scan);
        }
    }

    private static void insertUsableWithCaveatFamilyStatuses(
        Security_Scan__c scan
    ) {
        insertSiteFamilyStatuses(scan, 'unsupported', 'source_not_exposed');
    }

    private static void insertSiteFamilyStatuses(
        Security_Scan__c scan,
        String siteState,
        String siteReason
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            Boolean siteExposure = entry.familyKey == 'site_exposure';
            Boolean delegatedAdmin = entry.familyKey == 'delegated_admin';
            details.add(
                buildFamilyStatusDetail(
                    scan,
                    entry.familyKey,
                    siteExposure
                        ? siteState
                        : delegatedAdmin ? 'zero_observed' : 'observed',
                    siteExposure
                        ? siteReason
                        : delegatedAdmin
                              ? 'zero_metrics_observed'
                              : 'metrics_observed'
                )
            );
        }
        SecurityObservatoryTestAccess.insertDetails(details);
        insertDelegatedAdminZeroMetrics(scan);
    }

    private static void insertDelegatedAdminZeroMetrics(Security_Scan__c scan) {
        for (
            String metricKey : new List<String>{
                'delegated_admin.group_count',
                'delegated_admin.active_member_count',
                'delegated_admin.grant_count',
                'delegated_admin.risk_count'
            }
        ) {
            insertMetric(scan, 'Identity', metricKey, 0);
        }
    }

    private static Map<String, SecurityRetainedScanHistoryService.FamilyExplanation> explanationsByLabel(
        List<SecurityRetainedScanHistoryService.FamilyExplanation> families
    ) {
        Map<String, SecurityRetainedScanHistoryService.FamilyExplanation> familiesByLabel = new Map<String, SecurityRetainedScanHistoryService.FamilyExplanation>();
        for (
            SecurityRetainedScanHistoryService.FamilyExplanation family : families
        ) {
            familiesByLabel.put(family.familyLabel, family);
        }
        return familiesByLabel;
    }

    private static Security_Scan_Detail__c buildFamilyStatusDetail(
        Security_Scan__c scan,
        String familyKey,
        String state,
        String reason
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c =
            'history-status:' +
            familyKey +
            ':' +
            String.valueOf(scan.Id);
        detail.Section__c = 'Scanner Family Evidence';
        detail.MetricKey__c = 'scanner_family.' + familyKey + '.status';
        detail.DetailType__c = 'Scanner Family Evidence Status';
        detail.Status__c = state;
        detail.ApiType__c = reason;
        detail.Count__c = state == 'observed' ? 1 : 0;
        detail.RiskLevel__c = state == 'scanner_error' ? 'Error' : 'Info';
        detail.Evidence__c = 'Safe retained scanner-family state.';
        detail.Recommendation__c = 'Review retained evidence manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scan.RetainUntil__c;
        detail.ScannerFamilyKey__c = familyKey;
        return detail;
    }

    private static void insertPrincipalUnauthenticatedDiagnostic(
        Security_Scan__c scan
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scan.Id;
        detail.DetailKey__c =
            'history-principal-diagnostic:' + String.valueOf(scan.Id);
        detail.Section__c = 'Named Credentials';
        detail.MetricKey__c = 'named_credentials.source_availability';
        detail.DetailType__c = 'Source Availability';
        detail.Status__c = 'PrincipalUnauthenticated';
        detail.ApiType__c = 'source_unavailable';
        detail.Count__c = 1;
        detail.RiskLevel__c = 'Medium';
        detail.Evidence__c = 'Safe source availability evidence.';
        detail.Recommendation__c = 'Review the self-callout setup manually.';
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scan.RetainUntil__c;
        detail.ScannerFamilyKey__c = 'named_credentials';
        SecurityObservatoryTestAccess.insertRecord(detail);
    }

    private static void insertSiteMetrics(
        Security_Scan__c scan,
        Integer siteCount
    ) {
        for (
            String metricKey : new List<String>{
                'site.total_count',
                'site.active_count',
                'site.inactive_count',
                'site.public_exposure_count'
            }
        ) {
            insertSiteMetric(scan, metricKey, siteCount);
        }
    }

    private static void insertExperienceCloudMetrics(
        Security_Scan__c scan,
        Integer networkCount
    ) {
        for (
            String metricKey : new List<String>{
                'experiencecloud.network_count',
                'experiencecloud.active_network_count'
            }
        ) {
            insertMetric(scan, 'Experience Cloud', metricKey, networkCount);
        }
    }

    private static void insertSiteMetric(
        Security_Scan__c scan,
        String metricKey,
        Integer siteCount
    ) {
        insertMetric(scan, 'Sites', metricKey, siteCount);
    }

    private static void insertMetric(
        Security_Scan__c scan,
        String section,
        String metricKey,
        Integer metricCount
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = scan.Id;
        metric.ScanDate__c = scan.ScanDate__c;
        metric.Section__c = section;
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = metricKey;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = metricCount;
        metric.Severity__c = 'Info';
        metric.DisplayOrder__c = 1;
        metric.Evidence__c = 'Safe retained Site evidence.';
        metric.Recommendation__c = 'Review manually.';
        SecurityObservatoryTestAccess.insertRecord(metric);
    }
}
