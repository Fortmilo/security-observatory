@IsTest
private class SecurityScanDmlHeadroomServiceTest {
    private static final List<String> GUARDED_KEYS = new List<String>{
        'health_check',
        'user_security',
        'auth_sessions',
        'login_history',
        'identity_policy_drift',
        'delegated_admin',
        'login_access'
    };

    @IsTest
    static void reserveArithmeticAndMandatoryCatalogueAreExact() {
        System.assertEquals(
            27,
            SecurityScanDmlHeadroomService.getPostReserve(1, false)
        );
        System.assertEquals(
            1049,
            SecurityScanDmlHeadroomService.getPostReserve(1, true)
        );
        System.assertEquals(
            1049,
            SecurityScanDmlHeadroomService.getPostReserve(1, true),
            'The final guarded reserve follows the current production constants.'
        );
        System.assertEquals(
            33,
            SecurityScanDmlHeadroomService.getPostReserve(7, false)
        );
        System.assertEquals(
            1055,
            SecurityScanDmlHeadroomService.getPostReserve(7, true)
        );

        List<Integer> expectedBounds = new List<Integer>{
            7,
            10,
            13,
            12,
            12,
            7,
            9
        };
        Integer totalBound = 0;
        for (Integer index = 0; index < GUARDED_KEYS.size(); index++) {
            Integer actualBound = SecurityScanDmlHeadroomService.getMandatoryBound(
                GUARDED_KEYS[index]
            );
            System.assertEquals(expectedBounds[index], actualBound);
            totalBound += actualBound;
        }
        System.assertEquals(70, totalBound);
        System.assertEquals(
            null,
            SecurityScanDmlHeadroomService.getMandatoryBound('oauth_tokens')
        );
        System.assertEquals(
            7,
            SecurityScanDmlHeadroomService.getMandatoryBound('delegated_admin'),
            'Delegated Admin is part of the current saved-scan DML plan.'
        );
    }

    @IsTest
    static void delegatedAdminCapacityUsesItsActualSavedPlanSegment() {
        List<String> plan = SecurityScanQueueable.FULL_SCAN_SCANNER_KEYS;
        Integer delegatedIndex = plan.indexOf('delegated_admin');
        Integer segmentEnd = SecurityScanQueueable.resolveExecutionSegmentEndIndex(
            plan,
            delegatedIndex
        );
        System.assertEquals(delegatedIndex + 1, segmentEnd);
        System.assertEquals(2, segmentEnd - delegatedIndex + 1);

        SecurityScanDmlHeadroomService.enterSegmentScanner(
            plan,
            delegatedIndex,
            segmentEnd,
            false
        );
        try {
            Integer availableRows =
                Limits.getLimitDmlRows() - Limits.getDmlRows();
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                availableRows - 44;
            SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
                'delegated_admin',
                7
            );
            System.assertEquals(
                0,
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'delegated_admin',
                    7
                ),
                'The Tooling API callout begins a two-scanner segment: 7 Delegated Admin rows, 9 Login Access rows, and 28 post rows.'
            );
        } finally {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }
    }

    @IsTest
    static void selectiveFinalAndConstrainedNonFinalSegmentsKeepTheirReserves() {
        List<String> finalPlan = new List<String>{ 'health_check' };
        SecurityScanDmlHeadroomService.enterSegmentScanner(
            finalPlan,
            0,
            0,
            true
        );
        try {
            Integer availableRows =
                Limits.getLimitDmlRows() - Limits.getDmlRows();
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                availableRows - 1056;
            SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
                'health_check',
                7
            );
            System.assertEquals(
                0,
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'health_check',
                    7
                ),
                'Final selective execution must protect the 1,022 completion rows.'
            );
        } finally {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }

        List<String> nonFinalPlan = new List<String>{
            'health_check',
            'user_security'
        };
        SecurityScanDmlHeadroomService.enterSegmentScanner(
            nonFinalPlan,
            0,
            1,
            false
        );
        try {
            Integer availableRows =
                Limits.getLimitDmlRows() - Limits.getDmlRows();
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                availableRows - 46;
            System.assertEquals(
                1,
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'health_check',
                    7
                ),
                '46 remaining - 7 own - 10 downstream - 28 post = 1.'
            );
        } finally {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }
    }

    @IsTest
    static void mandatoryFailureOccursBeforeAnyDmlAndExcludesDownstreamBound() {
        SecurityScanDmlHeadroomService.enterSegmentScanner(
            GUARDED_KEYS,
            0,
            6,
            false
        );
        Integer usedBefore = Limits.getDmlRows();
        try {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                Limits.getLimitDmlRows() -
                usedBefore -
                39;
            Boolean didThrow = false;
            try {
                SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
                    'health_check',
                    7
                );
            } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
                didThrow = true;
                System.assertEquals(
                    'Scanner DML headroom is unavailable.',
                    ex.getMessage()
                );
            }
            System.assert(
                didThrow,
                'The fixed controlled exception must precede scanner DML.'
            );
            System.assertEquals(usedBefore, Limits.getDmlRows());

            // Exactly 7 mandatory + 33 post rows fit; downstream 63 is not a
            // first-DML requirement because each later scanner checks itself.
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                Limits.getLimitDmlRows() -
                usedBefore -
                40;
            SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
                'health_check',
                7
            );
        } finally {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }
    }

    @IsTest
    static void optionalCapacityRereadsLiveDmlAndProtectsDownstreamAndFinalisation() {
        SecurityScanDmlHeadroomService.enterSegmentScanner(
            GUARDED_KEYS,
            0,
            6,
            false
        );
        try {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = 7000;
            Integer expected =
                Limits.getLimitDmlRows() -
                Limits.getDmlRows() -
                7000 -
                7 -
                63 -
                33;
            System.assertEquals(
                expected,
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'health_check',
                    7
                )
            );

            Integer beforeWrite = SecurityScanDmlHeadroomService.getOptionalCapacity(
                'health_check',
                7
            );
            Integer usedBeforeWrite = Limits.getDmlRows();
            insert new Account(Name = 'Headroom live row test');
            Integer actualWriteRows = Limits.getDmlRows() - usedBeforeWrite;
            System.assert(actualWriteRows > 0);
            System.assertEquals(
                beforeWrite - actualWriteRows,
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'health_check',
                    7
                ),
                'A later optional write must see live rows used by earlier writes.'
            );
        } finally {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }

        SecurityScanDmlHeadroomService.enterSegmentScanner(
            GUARDED_KEYS,
            6,
            6,
            false
        );
        try {
            // Worked example: before Login Access, about 7,041 used rows.
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                7041 - Limits.getDmlRows();
            System.assertEquals(
                2923,
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'login_access',
                    9
                ),
                '10,000 - 7,041 - own 9 - downstream 0 - post 27.'
            );
        } finally {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }

        SecurityScanDmlHeadroomService.enterSegmentScanner(
            GUARDED_KEYS,
            6,
            6,
            true
        );
        try {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                7041 - Limits.getDmlRows();
            System.assertEquals(
                1901,
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'login_access',
                    9
                ),
                'Final-segment capacity must also reserve 1,022 completion rows.'
            );
        } finally {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }
    }

    @IsTest
    static void pinnedRowsSurviveSelectionAndCoverageDetailIsSafe() {
        Security_Finding__c pinnedFinding = new Security_Finding__c();
        Security_Finding__c optionalFinding = new Security_Finding__c();
        System.assertEquals(
            new List<Security_Finding__c>{ pinnedFinding },
            SecurityScanDmlHeadroomService.selectFindings(
                new List<Security_Finding__c>{ pinnedFinding },
                new List<Security_Finding__c>{ optionalFinding },
                0
            )
        );
        System.assertEquals(
            2,
            SecurityScanDmlHeadroomService.selectFindings(
                    new List<Security_Finding__c>{ pinnedFinding },
                    new List<Security_Finding__c>{ optionalFinding },
                    1
                )
                .size()
        );
        Security_Scan_Detail__c pinnedDetail = new Security_Scan_Detail__c();
        Security_Scan_Detail__c optionalDetail = new Security_Scan_Detail__c();
        System.assertEquals(
            new List<Security_Scan_Detail__c>{ pinnedDetail },
            SecurityScanDmlHeadroomService.selectDetails(
                new List<Security_Scan_Detail__c>{ pinnedDetail },
                new List<Security_Scan_Detail__c>{ optionalDetail },
                0
            )
        );
        System.assertEquals(
            2,
            SecurityScanDmlHeadroomService.selectDetails(
                    new List<Security_Scan_Detail__c>{ pinnedDetail },
                    new List<Security_Scan_Detail__c>{ optionalDetail },
                    1
                )
                .size()
        );

        Security_Scan_Detail__c coverage = SecurityScanDmlHeadroomService.buildCapacityCoverageDetail(
            UserInfo.getUserId(),
            'login_access',
            'Identity',
            12,
            4
        );
        System.assertEquals(
            SecurityEvidenceType.INFERRED,
            coverage.Evidence_Type__c
        );
        System.assertEquals('Source Coverage Check', coverage.DetailType__c);
        System.assertEquals(
            'login_access.source_coverage_gap',
            coverage.MetricKey__c
        );
        System.assertEquals('incomplete', coverage.Status__c);
        System.assertEquals('capacity_truncated', coverage.ApiType__c);
        System.assertEquals(12, coverage.Count__c);
        System.assertEquals('Medium', coverage.RiskLevel__c);
        System.assertEquals(true, coverage.SensitiveDataRedacted__c);
        System.assertEquals(Date.today().addDays(365), coverage.RetainUntil__c);
        System.assert(
            coverage.Evidence__c.contains(
                'Retained optional rows=12; omitted optional rows=4'
            )
        );

        Boolean rejectedNoTrim = false;
        try {
            SecurityScanDmlHeadroomService.buildCapacityCoverageDetail(
                UserInfo.getUserId(),
                'delegated_admin',
                'Identity',
                12,
                0
            );
        } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
            rejectedNoTrim = true;
        }
        System.assert(
            rejectedNoTrim,
            'Policy-only retention must not make a capacity row.'
        );
    }

    @IsTest
    static void capacityKeysStayOutsideFamilyReconciliationCatalogue() {
        Set<String> capacityKeys = new Set<String>();
        for (String scannerKey : GUARDED_KEYS) {
            Security_Scan_Detail__c detail = SecurityScanDmlHeadroomService.buildCapacityCoverageDetail(
                UserInfo.getUserId(),
                scannerKey,
                'Identity',
                0,
                1
            );
            capacityKeys.add(detail.MetricKey__c);
        }
        for (
            SecurityScannerFamilyEvidenceService.FamilyCatalogueEntry entry : SecurityScannerFamilyEvidenceService.getFamilyCatalogue()
        ) {
            for (String key : capacityKeys) {
                System.assertEquals(
                    false,
                    entry.expectedMetricKeys.contains(key)
                );
                System.assertEquals(
                    false,
                    entry.optionalMetricKeys.contains(key)
                );
                System.assertEquals(
                    false,
                    entry.detailCoverageKeys.contains(key)
                );
                System.assertEquals(
                    false,
                    entry.findingCoverageKeys.contains(key)
                );
            }
        }
    }

    @IsTest
    static void invalidContextAndMandatoryInputsFailClosed() {
        Boolean invalidPlanRejected = false;
        try {
            SecurityScanDmlHeadroomService.enterSegmentScanner(
                GUARDED_KEYS,
                7,
                7,
                false
            );
        } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
            invalidPlanRejected = true;
        }
        System.assert(invalidPlanRejected);
        System.assertEquals(
            false,
            SecurityScanDmlHeadroomService.hasSegmentContextForTest()
        );

        SecurityScanDmlHeadroomService.enterSegmentScanner(
            GUARDED_KEYS,
            0,
            5,
            true
        );
        try {
            Boolean mismatchRejected = false;
            try {
                SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
                    'user_security',
                    10
                );
            } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
                mismatchRejected = true;
            }
            System.assert(mismatchRejected);

            Boolean wrongBoundRejected = false;
            try {
                SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
                    'health_check',
                    5
                );
            } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
                wrongBoundRejected = true;
            }
            System.assert(wrongBoundRejected);

            Boolean invalidCapacityRejected = false;
            try {
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'health_check',
                    8
                );
            } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
                invalidCapacityRejected = true;
            }
            System.assert(invalidCapacityRejected);
        } finally {
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }
        System.assertEquals(
            false,
            SecurityScanDmlHeadroomService.hasSegmentContextForTest()
        );
        System.assertEquals(
            Limits.getLimitDmlRows() - Limits.getDmlRows() - 7,
            SecurityScanDmlHeadroomService.getOptionalCapacity(
                'health_check',
                7
            )
        );
    }

    @IsTest
    static void finalSegmentFailsBeforeDmlWhenOneReservedRowIsMissing() {
        Integer entersBefore = SecurityScanDmlHeadroomService.contextEnterCountForTest;
        Integer clearsBefore = SecurityScanDmlHeadroomService.contextClearCountForTest;
        SecurityScanDmlHeadroomService.enterSegmentScanner(
            new List<String>{ 'health_check' },
            0,
            0,
            true
        );
        try {
            System.assertEquals(
                entersBefore + 1,
                SecurityScanDmlHeadroomService.contextEnterCountForTest
            );
            System.assertEquals(
                true,
                SecurityScanDmlHeadroomService.hasSegmentContextForTest()
            );
            Integer usedBefore = Limits.getDmlRows();
            Integer availableRows = Limits.getLimitDmlRows() - usedBefore;
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                availableRows - 1055;
            Boolean rejected = false;
            try {
                SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
                    'health_check',
                    7
                );
            } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
                rejected = true;
                System.assertEquals(
                    'Scanner DML headroom is unavailable.',
                    ex.getMessage()
                );
            }
            System.assert(
                rejected,
                'The final reserve must fail one row short.'
            );
            System.assertEquals(usedBefore, Limits.getDmlRows());
            System.assertEquals(
                0,
                SecurityScanDmlHeadroomService.getOptionalCapacity(
                    'health_check',
                    7
                )
            );
        } finally {
            SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
            SecurityScanDmlHeadroomService.clearSegmentContext();
        }
        System.assertEquals(
            clearsBefore + 1,
            SecurityScanDmlHeadroomService.contextClearCountForTest
        );
        System.assertEquals(
            false,
            SecurityScanDmlHeadroomService.hasSegmentContextForTest()
        );
    }

    @IsTest
    static void unknownFamiliesAndAbsentOptionalBudgetsFailClosed() {
        System.assertEquals(
            true,
            SecurityScanDmlHeadroomService.isGuardedScanner('health_check')
        );
        System.assertEquals(
            false,
            SecurityScanDmlHeadroomService.isGuardedScanner('unknown_family')
        );

        Boolean invalidContextRejected = false;
        try {
            SecurityScanDmlHeadroomService.enterSegmentScanner(
                new List<String>{ 'unknown_family' },
                0,
                0,
                false
            );
        } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
            invalidContextRejected = true;
        }
        System.assert(invalidContextRejected);
        System.assertEquals(
            false,
            SecurityScanDmlHeadroomService.hasSegmentContextForTest()
        );

        Boolean invalidFamilyRejected = false;
        try {
            SecurityScanDmlHeadroomService.requireMandatoryHeadroom(
                'unknown_family',
                1
            );
        } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
            invalidFamilyRejected = true;
        }
        System.assert(invalidFamilyRejected);

        Boolean invalidReserveRejected = false;
        try {
            SecurityScanDmlHeadroomService.getPostReserve(0, false);
        } catch (SecurityScanDmlHeadroomService.DmlHeadroomException ex) {
            invalidReserveRejected = true;
        }
        System.assert(invalidReserveRejected);

        Security_Finding__c pinnedFinding = new Security_Finding__c();
        System.assertEquals(
            new List<Security_Finding__c>{ pinnedFinding },
            SecurityScanDmlHeadroomService.selectFindings(
                new List<Security_Finding__c>{ pinnedFinding },
                new List<Security_Finding__c>{ new Security_Finding__c() },
                null
            )
        );
        System.assertEquals(
            0,
            SecurityScanDmlHeadroomService.selectFindings(null, null, null)
                .size()
        );

        Security_Scan_Detail__c pinnedDetail = new Security_Scan_Detail__c();
        System.assertEquals(
            new List<Security_Scan_Detail__c>{ pinnedDetail },
            SecurityScanDmlHeadroomService.selectDetails(
                new List<Security_Scan_Detail__c>{ pinnedDetail },
                new List<Security_Scan_Detail__c>{
                    new Security_Scan_Detail__c()
                },
                null
            )
        );
        System.assertEquals(
            0,
            SecurityScanDmlHeadroomService.selectDetails(null, null, null)
                .size()
        );
    }
}
