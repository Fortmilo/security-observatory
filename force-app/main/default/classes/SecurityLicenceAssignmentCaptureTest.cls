@IsTest
private class SecurityLicenceAssignmentCaptureTest {
    private static final String PACKAGE_HOLDING_ONE = '050000000000001AAA';
    private static final String PACKAGE_HOLDING_TWO = '050000000000002AAA';
    private static final String PSL_HOLDING = '0PL000000000001AAA';
    private static final String USER_LICENCE_HOLDING = '100000000000001AAA';
    private static final Integer PACKAGE_FAMILY_RESERVE = 1048;
    private static final Integer PERMISSION_SET_FAMILY_RESERVE = 1047;
    private static final Integer SALESFORCE_USER_FAMILY_RESERVE = 1046;

    private class StubAssignmentProvider extends SecurityLicenceAssignmentCaptureService.AssignmentProvider {
        private Map<String, SecurityLicenceAssignmentCaptureService.CaptureQueryResult> resultsByFamily = new Map<String, SecurityLicenceAssignmentCaptureService.CaptureQueryResult>();
        private Integer invocationCount = 0;
        private Integer lastRowLimit;

        protected override SecurityLicenceAssignmentCaptureService.CaptureQueryResult queryAssignments(
            String licenceFamily,
            Set<String> holdingIds,
            Integer rowLimit
        ) {
            invocationCount++;
            lastRowLimit = rowLimit;
            SecurityLicenceAssignmentCaptureService.CaptureQueryResult result = resultsByFamily.get(
                licenceFamily
            );
            return result == null
                ? new SecurityLicenceAssignmentCaptureService.CaptureQueryResult()
                : result;
        }

        private SecurityLicenceAssignmentCaptureService.CaptureQueryResult queryWithPlatformProvider(
            String licenceFamily,
            Set<String> holdingIds,
            Integer rowLimit
        ) {
            return super.queryAssignments(licenceFamily, holdingIds, rowLimit);
        }
    }

    private class StubGovernorLimitProvider extends SecurityLicenceAssignmentCaptureService.GovernorLimitProvider {
        private Integer dmlRows = 0;
        private Integer dmlLimit = 10000;
        private Integer queryRows = 0;
        private Integer queryLimit = 50000;
        private List<Integer> dmlRowsResponses = new List<Integer>();

        protected override Integer getDmlRows() {
            if (!dmlRowsResponses.isEmpty()) {
                dmlRows = dmlRowsResponses.remove(0);
            }
            return dmlRows;
        }

        protected override Integer getLimitDmlRows() {
            return dmlLimit;
        }

        protected override Integer getQueryRows() {
            return queryRows;
        }

        protected override Integer getLimitQueryRows() {
            return queryLimit;
        }
    }

    private class StubPersistenceProvider extends SecurityLicenceAssignmentCaptureService.PersistenceProvider {
        private StubGovernorLimitProvider governor;
        private Integer assignmentInvocationCount = 0;
        private Integer summaryInvocationCount = 0;
        private List<Security_Asset_Usage__c> assignmentRows = new List<Security_Asset_Usage__c>();
        private List<Security_Scan_Detail__c> summaryRows = new List<Security_Scan_Detail__c>();

        private StubPersistenceProvider(StubGovernorLimitProvider governor) {
            this.governor = governor;
        }

        protected override List<SecurityLicenceAssignmentCaptureService.PersistenceResult> upsertAssignmentRows(
            List<Security_Asset_Usage__c> rows
        ) {
            assignmentInvocationCount++;
            assignmentRows = rows == null
                ? new List<Security_Asset_Usage__c>()
                : rows.clone();
            governor.dmlRows += assignmentRows.size();
            List<SecurityLicenceAssignmentCaptureService.PersistenceResult> results = new List<SecurityLicenceAssignmentCaptureService.PersistenceResult>();
            for (Integer index = 0; index < assignmentRows.size(); index++) {
                results.add(
                    new SecurityLicenceAssignmentCaptureService.PersistenceResult(
                        true
                    )
                );
            }
            return results;
        }

        protected override void upsertSummaryRows(
            List<Security_Scan_Detail__c> rows
        ) {
            summaryInvocationCount++;
            summaryRows = rows == null
                ? new List<Security_Scan_Detail__c>()
                : rows.clone();
            governor.dmlRows += summaryRows.size();
        }
    }

    private class RealPartialAssignmentProvider extends SecurityLicenceAssignmentCaptureService.PersistenceProvider {
        protected override List<SecurityLicenceAssignmentCaptureService.PersistenceResult> upsertAssignmentRows(
            List<Security_Asset_Usage__c> rows
        ) {
            rows[1].SecurityScan__c = null;
            return super.upsertAssignmentRows(rows);
        }
    }

    private class SummaryFailureAfterDmlProvider extends SecurityLicenceAssignmentCaptureService.PersistenceProvider {
        private Boolean assignmentDmlCompleted = false;
        private Boolean summaryDmlCompleted = false;

        protected override List<SecurityLicenceAssignmentCaptureService.PersistenceResult> upsertAssignmentRows(
            List<Security_Asset_Usage__c> rows
        ) {
            List<SecurityLicenceAssignmentCaptureService.PersistenceResult> results = super.upsertAssignmentRows(
                rows
            );
            assignmentDmlCompleted = true;
            return results;
        }

        protected override void upsertSummaryRows(
            List<Security_Scan_Detail__c> rows
        ) {
            super.upsertSummaryRows(rows);
            summaryDmlCompleted = true;
            throw new SecurityLicenceAssignmentCaptureService.CaptureException(
                'Forced summary failure after DML.'
            );
        }
    }

    @IsTest
    static void platformProviderUsesDocumentedFamilyPredicates() {
        StubAssignmentProvider provider = new StubAssignmentProvider();
        Id userLicenceId = [
            SELECT UserLicenseId
            FROM Profile
            WHERE Id = :UserInfo.getProfileId()
            LIMIT 1
        ]
        .UserLicenseId;

        Test.startTest();
        SecurityLicenceAssignmentCaptureService.CaptureQueryResult packageResult = provider.queryWithPlatformProvider(
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
            new Set<String>{ PACKAGE_HOLDING_ONE },
            10
        );
        SecurityLicenceAssignmentCaptureService.CaptureQueryResult permissionSetResult = provider.queryWithPlatformProvider(
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
            new Set<String>{ PSL_HOLDING },
            10
        );
        SecurityLicenceAssignmentCaptureService.CaptureQueryResult userLicenceResult = provider.queryWithPlatformProvider(
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
            new Set<String>{ String.valueOf(userLicenceId) },
            10
        );
        SecurityLicenceAssignmentCaptureService.CaptureQueryResult invalidFamilyResult = provider.queryWithPlatformProvider(
            'Unsupported',
            new Set<String>{ PACKAGE_HOLDING_ONE },
            10
        );
        Test.stopTest();

        System.assertEquals(true, packageResult.available);
        System.assertEquals(true, permissionSetResult.available);
        System.assertEquals(true, userLicenceResult.available);
        System.assert(userLicenceResult.rows.size() > 0);
        System.assertEquals(true, userLicenceResult.rows[0].active);
        System.assertEquals(
            String.valueOf(userLicenceId),
            userLicenceResult.rows[0].holdingId
        );
        System.assertEquals(false, invalidFamilyResult.available);
    }

    @IsTest
    static void ceilingReserveAndCaptureLimitArithmeticAreExact() {
        System.assertEquals(
            1000,
            SecurityLicenceAssignmentCaptureService.MAX_ASSIGNMENT_ROWS_PER_FAMILY
        );
        System.assertEquals(
            1,
            SecurityLicenceAssignmentCaptureService.SBS_OUTCOME_DML_ROWS_PER_CONTROL
        );
        System.assertEquals(
            1,
            SecurityLicenceAssignmentCaptureService.SBS_COVERAGE_DML_ROWS_PER_CONTROL
        );
        System.assertEquals(
            1,
            SecurityLicenceAssignmentCaptureService.TOOLING_SETUP_STATUS_DETAIL_DML_ROWS
        );
        System.assertEquals(
            1,
            SecurityLicenceAssignmentCaptureService.TOOLING_CONNECTION_STATE_DML_ROWS
        );
        System.assertEquals(
            20,
            SecurityLicenceAssignmentCaptureService.SCANNER_FAMILY_STATUS_ROWS
        );
        System.assertEquals(
            SecurityScannerFamilyEvidenceService.getFamilyCatalogue().size(),
            SecurityLicenceAssignmentCaptureService.SCANNER_FAMILY_STATUS_ROWS,
            'The reserve follows the current scanner-family catalogue count.'
        );
        System.assertEquals(
            500,
            SecuritySbsControlOutcomeWriterService.MAX_CONTROL_COUNT
        );
        System.assertEquals(
            1024,
            SecurityLicenceAssignmentCaptureService.getSuccessMandatoryReserveRows(),
            'Success reserves completion, 20 family statuses, 500 SBS outcomes, 500 SBS coverage rows, two reachable Tooling rows, and final retention state.'
        );
        System.assertEquals(
            24,
            SecurityLicenceAssignmentCaptureService.getFailureWarningReserveRows(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
            )
        );
        System.assertEquals(
            23,
            SecurityLicenceAssignmentCaptureService.getFailureWarningReserveRows(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
            )
        );
        System.assertEquals(
            22,
            SecurityLicenceAssignmentCaptureService.getFailureWarningReserveRows(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
            )
        );
        System.assertEquals(
            PACKAGE_FAMILY_RESERVE,
            SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
            ),
            'Package capture reserves the complete success path plus failure finalisation and three current-or-remaining licence-family warning updates.'
        );
        System.assertEquals(
            PERMISSION_SET_FAMILY_RESERVE,
            SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
            )
        );
        System.assertEquals(
            SALESFORCE_USER_FAMILY_RESERVE,
            SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
            )
        );
        System.assertEquals(
            4,
            SecurityLicenceAssignmentCaptureService.getMaximumFinalTransactionSavepointCount()
        );
        System.assert(
            SecurityLicenceAssignmentCaptureService.getMaximumFinalTransactionSavepointCount() <=
            5,
            'At most three non-empty licence captures plus final runtime retention use four savepoints.'
        );

        Integer reserve = PACKAGE_FAMILY_RESERVE;
        System.assertEquals(
            2,
            SecurityLicenceAssignmentCaptureService.calculateCaptureLimit(
                10000,
                8948,
                2,
                reserve
            )
        );
        System.assertEquals(
            3,
            SecurityLicenceAssignmentCaptureService.calculateCaptureLimit(
                10000,
                8947,
                2,
                reserve
            )
        );
        System.assertEquals(
            999,
            SecurityLicenceAssignmentCaptureService.calculateCaptureLimit(
                10000,
                7951,
                2,
                reserve
            )
        );
        System.assertEquals(
            1000,
            SecurityLicenceAssignmentCaptureService.calculateCaptureLimit(
                10000,
                7950,
                2,
                reserve
            )
        );
        System.assertEquals(
            1000,
            SecurityLicenceAssignmentCaptureService.calculateCaptureLimit(
                10000,
                0,
                0,
                0
            ),
            'The approved ceiling applies even when more DML capacity is available.'
        );
    }

    @IsTest
    static void boundaryPopulation999IsRetainedCompletely() {
        runBoundary999(SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE);
    }

    @IsTest
    static void boundaryPopulation1000IsRetainedCompletely() {
        runBoundary1000(SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE);
    }

    @IsTest
    static void boundaryPopulation1001IsTruthfullyTruncated() {
        runBoundary1001(SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE);
    }

    @IsTest
    static void permissionSetBoundaryPopulation999IsRetainedCompletely() {
        runBoundary999(
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        );
    }

    @IsTest
    static void permissionSetBoundaryPopulation1000IsRetainedCompletely() {
        runBoundary1000(
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        );
    }

    @IsTest
    static void permissionSetBoundaryPopulation1001IsTruthfullyTruncated() {
        runBoundary1001(
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        );
    }

    @IsTest
    static void salesforceUserBoundaryPopulation999IsRetainedCompletely() {
        runBoundary999(
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
        );
    }

    @IsTest
    static void salesforceUserBoundaryPopulation1000IsRetainedCompletely() {
        runBoundary1000(
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
        );
    }

    @IsTest
    static void salesforceUserBoundaryPopulation1001IsTruthfullyTruncated() {
        runBoundary1001(
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
        );
    }

    @IsTest
    static void packageZeroQueryRowHeadroomIsIncompleteWithoutSourceAttempt() {
        runZeroQueryRowHeadroomProof(
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
        );
    }

    @IsTest
    static void permissionSetZeroQueryRowHeadroomIsIncompleteWithoutSourceAttempt() {
        runZeroQueryRowHeadroomProof(
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        );
    }

    @IsTest
    static void salesforceUserZeroQueryRowHeadroomIsIncompleteWithoutSourceAttempt() {
        runZeroQueryRowHeadroomProof(
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
        );
    }

    private static void runZeroQueryRowHeadroomProof(String licenceFamily) {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'licqry0' + familySeed(licenceFamily)
        );
        String knownHoldingId = holdingIdForFamily(licenceFamily);
        String unknownHoldingId = knownHoldingId.left(14) + '2AAA';

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan(
                'Everything',
                'CAPTURE-QUERY-ZERO-' + familySeed(licenceFamily)
            );
            StubAssignmentProvider assignmentStub = new StubAssignmentProvider();
            StubGovernorLimitProvider governor = new StubGovernorLimitProvider();
            governor.queryRows = governor.queryLimit;
            StubPersistenceProvider persistence = new StubPersistenceProvider(
                governor
            );
            SecurityLicenceAssignmentCaptureService.assignmentProvider = assignmentStub;
            SecurityLicenceAssignmentCaptureService.governorLimitProvider = governor;
            SecurityLicenceAssignmentCaptureService.persistenceProvider = persistence;

            try {
                SecurityLicenceAssignmentCaptureService.CaptureOutcome outcome = SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    licenceFamily,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(knownHoldingId, 'Known expected count', 2),
                        holding(
                            unknownHoldingId,
                            'Unknown expected count',
                            null
                        )
                    }
                );

                System.assertEquals(0, assignmentStub.invocationCount);
                System.assertEquals(0, persistence.assignmentInvocationCount);
                System.assertEquals(0, outcome.retainedRowCount);
                System.assertEquals(4, outcome.summaryRowCount);
                System.assertEquals(4, persistence.summaryRows.size());

                Map<String, Security_Scan_Detail__c> captureByHoldingId = new Map<String, Security_Scan_Detail__c>();
                Map<String, Security_Scan_Detail__c> expectedByHoldingId = new Map<String, Security_Scan_Detail__c>();
                for (Security_Scan_Detail__c row : persistence.summaryRows) {
                    if (
                        row.DetailType__c ==
                        SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
                    ) {
                        captureByHoldingId.put(row.SourceRecordId__c, row);
                    } else if (
                        row.DetailType__c ==
                        SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE
                    ) {
                        expectedByHoldingId.put(row.SourceRecordId__c, row);
                    }
                }

                for (
                    Security_Scan_Detail__c captureSummary : captureByHoldingId.values()
                ) {
                    System.assertEquals(
                        SecurityLicenceAssignmentCaptureService.STATUS_INCOMPLETE,
                        captureSummary.Status__c
                    );
                    System.assertNotEquals(
                        SecurityLicenceAssignmentCaptureService.STATUS_UNAVAILABLE,
                        captureSummary.Status__c
                    );
                    System.assertNotEquals(
                        SecurityLicenceAssignmentCaptureService.STATUS_COMPLETE,
                        captureSummary.Status__c
                    );
                    System.assertEquals(0, captureSummary.Count__c);
                }
                System.assertEquals(
                    2,
                    expectedByHoldingId.get(knownHoldingId).Count__c
                );
                System.assertEquals(
                    null,
                    expectedByHoldingId.get(unknownHoldingId).Count__c
                );
            } finally {
                resetCaptureProviders();
            }
        }
    }

    @IsTest
    static void rechecksLiveHeadroomAndPersistsZeroCaptureTruthfully() {
        runLiveHeadroomAndZeroHeadroomProof(
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
        );
    }

    @IsTest
    static void permissionSetRechecksLiveHeadroomAndZeroHeadroomTruthfully() {
        runLiveHeadroomAndZeroHeadroomProof(
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        );
    }

    @IsTest
    static void salesforceUserRechecksLiveHeadroomAndZeroHeadroomTruthfully() {
        runLiveHeadroomAndZeroHeadroomProof(
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
        );
    }

    private static void runLiveHeadroomAndZeroHeadroomProof(
        String licenceFamily
    ) {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'lichead' + familySeed(licenceFamily)
        );
        String holdingId = holdingIdForFamily(licenceFamily);

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan(
                'Everything',
                'CAPTURE-HEAD-' + familySeed(licenceFamily)
            );
            StubAssignmentProvider assignmentStub = new StubAssignmentProvider();
            assignmentStub.resultsByFamily.put(
                licenceFamily,
                resultOf(buildEvidenceRows(holdingId, 2), false, true)
            );
            StubGovernorLimitProvider governor = new StubGovernorLimitProvider();
            Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                licenceFamily
            );
            System.assertEquals(
                expectedFamilyReserve(licenceFamily),
                reserve,
                licenceFamily +
                ' live headroom proof must exercise its own post-capture reserve.'
            );
            governor.dmlRowsResponses.add(10000 - reserve - 2 - 1000);
            governor.dmlRowsResponses.add(10000 - reserve - 2 - 1);
            StubPersistenceProvider persistence = new StubPersistenceProvider(
                governor
            );
            SecurityLicenceAssignmentCaptureService.assignmentProvider = assignmentStub;
            SecurityLicenceAssignmentCaptureService.governorLimitProvider = governor;
            SecurityLicenceAssignmentCaptureService.persistenceProvider = persistence;

            try {
                SecurityLicenceAssignmentCaptureService.CaptureOutcome outcome = SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    licenceFamily,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(holdingId, 'Rechecked', 2)
                    }
                );
                System.assertEquals(1, outcome.retainedRowCount);
                System.assertEquals(1, persistence.assignmentRows.size());
                System.assertEquals(
                    'Incomplete',
                    getCapturedSummary(persistence.summaryRows).Status__c
                );
                System.assertEquals(
                    1,
                    getCapturedSummary(persistence.summaryRows).Count__c
                );
                System.assertEquals(
                    2,
                    getExpectedSummary(persistence.summaryRows).Count__c,
                    licenceFamily +
                    ' must keep the observed expected count when live headroom shrinks.'
                );
                System.assertEquals(
                    licenceFamily,
                    getCapturedSummary(persistence.summaryRows).ApiType__c
                );

                governor.dmlRowsResponses.clear();
                governor.dmlRows = 10000 - reserve - 2;
                assignmentStub.resultsByFamily.put(
                    licenceFamily,
                    resultOf(buildEvidenceRows(holdingId, 1), true, true)
                );
                persistence.assignmentRows.clear();
                persistence.summaryRows.clear();
                persistence.assignmentInvocationCount = 0;
                SecurityLicenceAssignmentCaptureService.CaptureOutcome zeroOutcome = SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    licenceFamily,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(holdingId, 'Zero headroom', null)
                    }
                );
                System.assertEquals(0, zeroOutcome.retainedRowCount);
                System.assertEquals(0, persistence.assignmentInvocationCount);
                System.assertEquals(
                    1,
                    assignmentStub.lastRowLimit,
                    licenceFamily +
                    ' zero safe headroom must inspect the sentinel row only.'
                );
                System.assertEquals(
                    'Incomplete',
                    getCapturedSummary(persistence.summaryRows).Status__c
                );
                System.assertEquals(
                    0,
                    getCapturedSummary(persistence.summaryRows).Count__c
                );
                System.assertEquals(
                    null,
                    getExpectedSummary(persistence.summaryRows).Count__c
                );
            } finally {
                resetCaptureProviders();
            }
        }
    }

    @IsTest
    static void summaryDeficitFailsClosedBeforeSummaryDml() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'licsum'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('Everything', 'CAPTURE-SUM');
            StubAssignmentProvider assignmentStub = new StubAssignmentProvider();
            assignmentStub.resultsByFamily.put(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                resultOf(
                    new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>(),
                    false,
                    true
                )
            );
            StubGovernorLimitProvider governor = new StubGovernorLimitProvider();
            Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
            );
            governor.dmlRows = 10000 - reserve - 1;
            StubPersistenceProvider persistence = new StubPersistenceProvider(
                governor
            );
            SecurityLicenceAssignmentCaptureService.assignmentProvider = assignmentStub;
            SecurityLicenceAssignmentCaptureService.governorLimitProvider = governor;
            SecurityLicenceAssignmentCaptureService.persistenceProvider = persistence;

            try {
                Boolean failedClosed = false;
                try {
                    SecurityLicenceAssignmentCaptureService.capture(
                        scan,
                        SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                        new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                            holding(PACKAGE_HOLDING_ONE, 'Summary deficit', 0)
                        }
                    );
                } catch (SecurityLicenceAssignmentCaptureService.CaptureException ex) {
                    failedClosed = true;
                    System.assert(
                        ex.getMessage()
                            .contains(
                                'could not preserve required DML headroom'
                            )
                    );
                }
                System.assertEquals(true, failedClosed);
                System.assertEquals(0, persistence.summaryInvocationCount);
            } finally {
                resetCaptureProviders();
            }
        }
    }

    @IsTest
    static void realPartialAssignmentUpsertRetainsSuccessAndMarksIncomplete() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'licfail'
        );
        User retainedUser = createUser('licparta');
        User rejectedUser = createUser('licpartb');

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('Everything', 'CAPTURE-FAIL');
            StubAssignmentProvider assignmentStub = new StubAssignmentProvider();
            assignmentStub.resultsByFamily.put(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                resultOf(
                    new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>{
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            retainedUser.Id,
                            'Retained partial user',
                            'retained-partial@example.test',
                            true
                        ),
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            rejectedUser.Id,
                            'Rejected partial user',
                            'rejected-partial@example.test',
                            true
                        )
                    },
                    false,
                    true
                )
            );
            SecurityLicenceAssignmentCaptureService.assignmentProvider = assignmentStub;
            SecurityLicenceAssignmentCaptureService.persistenceProvider = new RealPartialAssignmentProvider();

            try {
                SecurityLicenceAssignmentCaptureService.CaptureOutcome outcome = SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(PACKAGE_HOLDING_ONE, 'Partial upsert', null)
                    }
                );
                System.assertEquals(1, outcome.retainedRowCount);
            } finally {
                resetCaptureProviders();
            }

            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'The production partial-success overload must retain only the valid assignment row.'
            );
            String captureDetailType = SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE;
            String expectedDetailType = SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE;
            Map<String, Security_Scan_Detail__c> summariesByType = new Map<String, Security_Scan_Detail__c>();
            for (Security_Scan_Detail__c detail : [
                SELECT DetailType__c, Status__c, Count__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
            ]) {
                summariesByType.put(detail.DetailType__c, detail);
            }
            System.assertEquals(2, summariesByType.size());
            System.assertEquals(
                'Incomplete',
                summariesByType.get(captureDetailType).Status__c
            );
            System.assertEquals(
                1,
                summariesByType.get(captureDetailType).Count__c,
                'Only the successful assignment row contributes to the captured count.'
            );
            System.assertEquals(
                null,
                summariesByType.get(expectedDetailType).Count__c
            );
        }
    }

    @IsTest
    static void summaryFailureRollsBackAssignmentsAndSummariesAtomically() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'licatomic'
        );
        User assignee = createUser('licatomicuser');

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('Everything', 'CAPTURE-ATOMIC');
            StubAssignmentProvider assignmentStub = new StubAssignmentProvider();
            assignmentStub.resultsByFamily.put(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                resultOf(
                    new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>{
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            assignee.Id,
                            'Atomic user',
                            'atomic-user@example.test',
                            true
                        )
                    },
                    false,
                    true
                )
            );
            SecurityLicenceAssignmentCaptureService.assignmentProvider = assignmentStub;
            SummaryFailureAfterDmlProvider persistence = new SummaryFailureAfterDmlProvider();
            SecurityLicenceAssignmentCaptureService.persistenceProvider = persistence;

            Boolean failedAtomically = false;
            try {
                SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(PACKAGE_HOLDING_ONE, 'Atomic package', 1)
                    }
                );
            } catch (SecurityLicenceAssignmentCaptureService.CaptureException ex) {
                failedAtomically = true;
                System.assertEquals(
                    'Licence assignment capture could not be persisted atomically.',
                    ex.getMessage()
                );
            } finally {
                resetCaptureProviders();
            }

            System.assertEquals(true, failedAtomically);
            System.assertEquals(true, persistence.assignmentDmlCompleted);
            System.assertEquals(true, persistence.summaryDmlCompleted);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'Assignment rows must not survive a summary failure.'
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                ],
                'The all-or-none summary write and capture savepoint must leave no partial summaries.'
            );
        }
    }

    @IsTest
    static void sharedGuardPreservesLaterFamilyWarningsAndSanitisesMessages() {
        StubGovernorLimitProvider governor = new StubGovernorLimitProvider();
        governor.dmlRows =
            governor.dmlLimit -
            SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
            ) -
            1;
        SecurityLicenceAssignmentCaptureService.governorLimitProvider = governor;

        try {
            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                1,
                'metric insert'
            );
            governor.dmlRows += 2;

            Boolean permissionSetRefused = false;
            try {
                SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                    SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                    1,
                    'unapproved-operation-label'
                );
            } catch (SecurityLicenceAssignmentCaptureService.CaptureException ex) {
                permissionSetRefused = true;
                System.assertEquals(
                    false,
                    ex.getMessage().contains('unapproved-operation-label')
                );
                System.assert(ex.getMessage().contains('persistence'));
            }
            System.assertEquals(true, permissionSetRefused);

            governor.dmlRows++;
            Boolean salesforceUserRefused = false;
            try {
                SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                    SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
                    1,
                    'detail insert'
                );
            } catch (SecurityLicenceAssignmentCaptureService.CaptureException ex) {
                salesforceUserRefused = true;
            }
            System.assertEquals(true, salesforceUserRefused);

            SecurityLicenceAssignmentCaptureService.assertLicenceScannerDmlHeadroom(
                'Unsupported family label',
                0,
                'unapproved-operation-label'
            );
        } finally {
            resetCaptureProviders();
        }
    }

    @IsTest
    static void topIssuesSkipsAssignmentQueriesAndSummaryRows() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'liccapture'
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('TopIssues', 'CAPTURE-TOP');
            StubAssignmentProvider provider = new StubAssignmentProvider();
            SecurityLicenceAssignmentCaptureService.assignmentProvider = provider;

            SecurityLicenceAssignmentCaptureService.CaptureOutcome outcome = SecurityLicenceAssignmentCaptureService.capture(
                scan,
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                    holding(PACKAGE_HOLDING_ONE, 'Top Issues Package', 5)
                }
            );

            System.assertEquals(0, provider.invocationCount);
            System.assertEquals(0, outcome.retainedRowCount);
            System.assertEquals(0, outcome.summaryRowCount);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
        }
    }

    @IsTest
    static void capturesAllFamiliesDeduplicatesAndPreservesHoldingGrain() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'liccapture'
        );
        User activeUser = createUser('licact');
        User inactiveEvidenceUser = createUser('licina');

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan('Everything', 'CAPTURE-ALL');
            StubAssignmentProvider provider = new StubAssignmentProvider();
            provider.resultsByFamily.put(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                resultOf(
                    new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>{
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            activeUser.Id,
                            'Active User access_' +
                            ('token=unsafe ' + SecurityIpTestInputs.IPV4),
                            'active.session_' + 'id=unsafe@example.test',
                            true
                        ),
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            inactiveEvidenceUser.Id,
                            'Inactive User',
                            'inactive@example.test',
                            false
                        ),
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            activeUser.Id,
                            'Duplicate Active User',
                            'duplicate@example.test',
                            true
                        ),
                        evidence(
                            PACKAGE_HOLDING_TWO,
                            activeUser.Id,
                            'Cross Holding User',
                            'cross@example.test',
                            true
                        )
                    },
                    false,
                    true
                )
            );
            provider.resultsByFamily.put(
                SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                resultOf(
                    new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>{
                        evidence(
                            PSL_HOLDING,
                            inactiveEvidenceUser.Id,
                            'PSL User',
                            'psl@example.test',
                            false
                        )
                    },
                    false,
                    true
                )
            );
            provider.resultsByFamily.put(
                SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
                resultOf(
                    new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>{
                        evidence(
                            USER_LICENCE_HOLDING,
                            activeUser.Id,
                            'Salesforce User Licence User',
                            'userlicence@example.test',
                            true
                        )
                    },
                    false,
                    true
                )
            );
            SecurityLicenceAssignmentCaptureService.assignmentProvider = provider;

            try {
                Test.startTest();
                SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(PACKAGE_HOLDING_ONE, 'Package One', 2),
                        holding(PACKAGE_HOLDING_TWO, 'Package Two', 2)
                    }
                );
                SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(PSL_HOLDING, 'Permission Set Licence', 1)
                    }
                );
                SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(USER_LICENCE_HOLDING, 'Salesforce Licence', 1)
                    }
                );
                SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(PACKAGE_HOLDING_ONE, 'Package One', 2),
                        holding(PACKAGE_HOLDING_TWO, 'Package Two', 2)
                    }
                );
                Test.stopTest();
            } finally {
                SecurityLicenceAssignmentCaptureService.assignmentProvider = new SecurityLicenceAssignmentCaptureService.AssignmentProvider();
            }

            List<Security_Asset_Usage__c> rows = [
                SELECT
                    AssignmentKey__c,
                    AssigneeDisplayName__c,
                    Username__c,
                    UserActive__c,
                    UsageStatus__c,
                    UsageType__c,
                    LicenceSource__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    Evidence__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
            ];
            System.assertEquals(5, rows.size());
            Set<String> keys = new Set<String>();
            Set<String> familyHoldingPairs = new Set<String>();

            for (Security_Asset_Usage__c row : rows) {
                System.assertEquals(64, row.AssignmentKey__c.length());
                System.assertEquals(false, keys.contains(row.AssignmentKey__c));
                keys.add(row.AssignmentKey__c);
                familyHoldingPairs.add(
                    row.LicenceSource__c + '|' + row.SourceRecordId__c
                );
                System.assertEquals(null, row.Evidence__c);
                System.assertEquals(row.UsageType__c, row.LicenceSource__c);
                System.assertNotEquals(null, row.SourceObjectApiName__c);
            }

            String forbiddenIpPattern = '%' + SecurityIpTestInputs.IPV4 + '%';
            System.assertEquals(4, familyHoldingPairs.size());
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND (AssigneeDisplayName__c LIKE '%unsafe%'
                        OR Username__c LIKE '%unsafe%'
                        OR AssigneeDisplayName__c LIKE :forbiddenIpPattern)
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND UsageStatus__c = 'Inactive'
                        AND SourceRecordId__c = :PACKAGE_HOLDING_ONE
                ]
            );

            String captureDetailType = SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE;
            Map<String, Security_Scan_Detail__c> capturesByHolding = new Map<String, Security_Scan_Detail__c>();
            for (Security_Scan_Detail__c detail : [
                SELECT SourceRecordId__c, Status__c, Count__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND DetailType__c = :captureDetailType
            ]) {
                capturesByHolding.put(detail.SourceRecordId__c, detail);
            }
            System.assertEquals(4, capturesByHolding.size());
            System.assertEquals(
                'Complete',
                capturesByHolding.get(PACKAGE_HOLDING_ONE).Status__c
            );
            System.assertEquals(
                Decimal.valueOf('2'),
                capturesByHolding.get(PACKAGE_HOLDING_ONE).Count__c
            );
            System.assertEquals(
                'Incomplete',
                capturesByHolding.get(PACKAGE_HOLDING_TWO).Status__c
            );
        }
    }

    @IsTest
    static void recordsNotCapturedUnavailableCompleteZeroNullAndLegacyStates() {
        runCaptureStateMatrix(
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
        );
    }

    @IsTest
    static void permissionSetRecordsEveryDocumentedCaptureState() {
        runCaptureStateMatrix(
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        );
    }

    @IsTest
    static void salesforceUserRecordsEveryDocumentedCaptureState() {
        runCaptureStateMatrix(
            SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
        );
    }

    private static void runCaptureStateMatrix(String licenceFamily) {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'licstate' + familySeed(licenceFamily)
        );
        String holdingId = holdingIdForFamily(licenceFamily);
        String familySuffix = familySeed(licenceFamily);

        System.runAs(adminUser) {
            StubAssignmentProvider provider = new StubAssignmentProvider();
            SecurityLicenceAssignmentCaptureService.CaptureQueryResult unavailable = resultOf(
                new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>(),
                false,
                false
            );
            provider.resultsByFamily.put(licenceFamily, unavailable);
            SecurityLicenceAssignmentCaptureService.assignmentProvider = provider;
            Security_Scan__c notCapturedScan = createScan(
                'Balanced',
                'CAPTURE-NOT-REQUESTED-' + familySuffix
            );
            Security_Scan__c unavailableScan = createScan(
                'Everything',
                'CAPTURE-UNAVAILABLE-' + familySuffix
            );
            Security_Scan__c zeroScan = createScan(
                'Everything',
                'CAPTURE-ZERO-' + familySuffix
            );
            Security_Scan__c nullExpectedScan = createScan(
                'Everything',
                'CAPTURE-NULL-' + familySuffix
            );
            Security_Scan__c legacyScan = createScan(
                null,
                'CAPTURE-LEGACY-' + familySuffix
            );

            try {
                SecurityLicenceAssignmentCaptureService.capture(
                    notCapturedScan,
                    licenceFamily,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(holdingId, 'Not requested', 3)
                    }
                );
                SecurityLicenceAssignmentCaptureService.capture(
                    unavailableScan,
                    licenceFamily,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(holdingId, 'Unavailable', 1)
                    }
                );

                provider.resultsByFamily.put(
                    licenceFamily,
                    resultOf(
                        new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>(),
                        false,
                        true
                    )
                );
                SecurityLicenceAssignmentCaptureService.capture(
                    zeroScan,
                    licenceFamily,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(holdingId, 'Zero', 0)
                    }
                );
                SecurityLicenceAssignmentCaptureService.capture(
                    nullExpectedScan,
                    licenceFamily,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(holdingId, 'Null expected', null)
                    }
                );
                SecurityLicenceAssignmentCaptureService.capture(
                    legacyScan,
                    licenceFamily,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(holdingId, 'Legacy', 1)
                    }
                );
            } finally {
                SecurityLicenceAssignmentCaptureService.assignmentProvider = new SecurityLicenceAssignmentCaptureService.AssignmentProvider();
            }

            String captureDetailType = SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE;
            Set<Id> stateScanIds = new Set<Id>{
                notCapturedScan.Id,
                unavailableScan.Id,
                zeroScan.Id,
                nullExpectedScan.Id,
                legacyScan.Id
            };
            Map<Id, Security_Scan_Detail__c> captureByScan = new Map<Id, Security_Scan_Detail__c>();
            for (Security_Scan_Detail__c detail : [
                SELECT SecurityScan__c, Status__c, Count__c, ApiType__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c IN :stateScanIds
                    AND DetailType__c = :captureDetailType
            ]) {
                captureByScan.put(detail.SecurityScan__c, detail);
            }
            System.assertEquals(
                'Not captured',
                captureByScan.get(notCapturedScan.Id).Status__c
            );
            System.assertEquals(
                licenceFamily,
                captureByScan.get(notCapturedScan.Id).ApiType__c,
                'Every capture summary must be stamped with its own licence family.'
            );
            System.assertEquals(
                'Unavailable',
                captureByScan.get(unavailableScan.Id).Status__c
            );
            System.assertEquals(
                'Complete',
                captureByScan.get(zeroScan.Id).Status__c
            );
            System.assertEquals(0, captureByScan.get(zeroScan.Id).Count__c);
            System.assertEquals(
                'Complete',
                captureByScan.get(nullExpectedScan.Id).Status__c
            );
            System.assertEquals(
                false,
                captureByScan.containsKey(legacyScan.Id)
            );

            String expectedDetailType = SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE;
            Security_Scan_Detail__c nullExpected = [
                SELECT Count__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :nullExpectedScan.Id
                    AND DetailType__c = :expectedDetailType
                LIMIT 1
            ];
            System.assertEquals(null, nullExpected.Count__c);
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c IN :stateScanIds
                ],
                'No state in this matrix may retain assignment identity rows.'
            );
            System.assertEquals(3, provider.invocationCount);
        }
    }

    @IsTest
    static void zeroCaptureLimitWithProvenEmptySourceRecordsCompleteZero() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'liczero'
        );

        System.runAs(adminUser) {
            for (
                String licenceFamily : new List<String>{
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET,
                    SecurityLicenceAssignmentCaptureService.FAMILY_SALESFORCE_USER
                }
            ) {
                Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                    licenceFamily
                );
                System.assertEquals(
                    expectedFamilyReserve(licenceFamily),
                    reserve
                );
                System.assertEquals(
                    0,
                    SecurityLicenceAssignmentCaptureService.calculateCaptureLimit(
                        10000,
                        10000 - reserve - 2,
                        2,
                        reserve
                    ),
                    licenceFamily +
                    ' must have no assignment capture headroom in this regression.'
                );
                assertZeroCaptureLimitOutcome(
                    licenceFamily,
                    'ZERO-EXPECTED',
                    0,
                    'Complete',
                    0
                );
                assertZeroCaptureLimitOutcome(
                    licenceFamily,
                    'NULL-EXPECTED',
                    null,
                    'Incomplete',
                    null
                );
                assertZeroCaptureLimitOutcome(
                    licenceFamily,
                    'POSITIVE-EXPECTED',
                    3,
                    'Incomplete',
                    3
                );
            }
        }
    }

    private static void assertZeroCaptureLimitOutcome(
        String licenceFamily,
        String caseSuffix,
        Decimal expectedCount,
        String expectedStatus,
        Decimal expectedSummaryCount
    ) {
        Security_Scan__c scan = createScan(
            'Everything',
            'CAPTURE-ZERO-LIMIT-' + familySeed(licenceFamily) + '-' + caseSuffix
        );
        String holdingId = holdingIdForFamily(licenceFamily);
        StubAssignmentProvider assignmentStub = new StubAssignmentProvider();
        assignmentStub.resultsByFamily.put(
            licenceFamily,
            resultOf(
                new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>(),
                false,
                true
            )
        );
        StubGovernorLimitProvider governor = new StubGovernorLimitProvider();
        Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
            licenceFamily
        );
        governor.dmlRows = 10000 - reserve - 2;
        StubPersistenceProvider persistence = new StubPersistenceProvider(
            governor
        );
        SecurityLicenceAssignmentCaptureService.assignmentProvider = assignmentStub;
        SecurityLicenceAssignmentCaptureService.governorLimitProvider = governor;
        SecurityLicenceAssignmentCaptureService.persistenceProvider = persistence;

        try {
            SecurityLicenceAssignmentCaptureService.CaptureOutcome outcome = SecurityLicenceAssignmentCaptureService.capture(
                scan,
                licenceFamily,
                new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                    holding(holdingId, 'Zero capture limit', expectedCount)
                }
            );
            System.assertEquals(0, outcome.retainedRowCount);
            System.assertEquals(2, outcome.summaryRowCount);
            System.assertEquals(
                0,
                persistence.assignmentInvocationCount,
                licenceFamily +
                ' must not attempt assignment DML without capture headroom.'
            );
            System.assertEquals(
                1,
                assignmentStub.lastRowLimit,
                licenceFamily +
                ' proves an empty source with the sentinel probe alone.'
            );
            System.assertEquals(
                expectedStatus,
                getCapturedSummary(persistence.summaryRows).Status__c,
                licenceFamily +
                    ' zero-capture-limit case ' +
                    caseSuffix +
                    ' must record its truthful status.'
            );
            System.assertEquals(
                0,
                getCapturedSummary(persistence.summaryRows).Count__c,
                licenceFamily +
                    ' zero-capture-limit case ' +
                    caseSuffix +
                    ' must record a captured count of zero.'
            );
            System.assertEquals(
                expectedSummaryCount,
                getExpectedSummary(persistence.summaryRows).Count__c,
                licenceFamily +
                    ' zero-capture-limit case ' +
                    caseSuffix +
                    ' must never fabricate an expected count.'
            );
        } finally {
            resetCaptureProviders();
        }
    }

    @IsTest
    static void rejectsInvalidInputsAndFailsClosedForMalformedEvidence() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'licinvalid'
        );
        User assignee = createUser('licbad');

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan(
                'Everything',
                'CAPTURE-INVALID-EVIDENCE'
            );
            StubAssignmentProvider provider = new StubAssignmentProvider();
            provider.resultsByFamily.put(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                resultOf(
                    new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>{
                        null,
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            null,
                            'Missing user',
                            'missing@example.test',
                            true
                        ),
                        evidence(
                            '050000000000099AAA',
                            assignee.Id,
                            'Unknown holding',
                            'unknown@example.test',
                            true
                        ),
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            assignee.Id,
                            'Unknown active state',
                            'unknown-state@example.test',
                            null
                        )
                    },
                    false,
                    true
                )
            );
            SecurityLicenceAssignmentCaptureService.assignmentProvider = provider;
            SecurityLicenceAssignmentCaptureService.HoldingInput blankHolding = holding(
                ' ',
                'Blank',
                1
            );
            SecurityLicenceAssignmentCaptureService.HoldingInput invalidHolding = holding(
                'not-an-id',
                'Invalid',
                1
            );

            try {
                Test.startTest();
                SecurityLicenceAssignmentCaptureService.CaptureQueryResult emptyProviderResult = provider.queryWithPlatformProvider(
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    null,
                    10
                );
                SecurityLicenceAssignmentCaptureService.CaptureOutcome nullScanOutcome = SecurityLicenceAssignmentCaptureService.capture(
                    null,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(PACKAGE_HOLDING_ONE, 'Ignored', 1)
                    }
                );
                SecurityLicenceAssignmentCaptureService.CaptureOutcome unsupportedFamilyOutcome = SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    'Unsupported',
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        holding(PACKAGE_HOLDING_ONE, 'Ignored', 1)
                    }
                );
                SecurityLicenceAssignmentCaptureService.CaptureOutcome emptyInputsOutcome = SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>()
                );
                SecurityLicenceAssignmentCaptureService.CaptureOutcome retainedOutcome = SecurityLicenceAssignmentCaptureService.capture(
                    scan,
                    SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                    new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                        null,
                        blankHolding,
                        invalidHolding,
                        holding(PACKAGE_HOLDING_ONE, 'Valid holding', -1)
                    }
                );
                Test.stopTest();

                System.assertEquals(true, emptyProviderResult.available);
                System.assertEquals(0, emptyProviderResult.rows.size());
                System.assertEquals(0, nullScanOutcome.retainedRowCount);
                System.assertEquals(
                    0,
                    unsupportedFamilyOutcome.retainedRowCount
                );
                System.assertEquals(0, emptyInputsOutcome.retainedRowCount);
                System.assertEquals(1, retainedOutcome.retainedRowCount);
                System.assertEquals(2, retainedOutcome.summaryRowCount);
                System.assertEquals(
                    null,
                    SecurityLicenceAssignmentCaptureService.sanitiseIdentityText(
                        null
                    )
                );
                String safeIdentityText = SecurityLicenceAssignmentCaptureService.sanitiseIdentityText(
                    ('Identity ' +
                    SecurityIpTestInputs.IPV4 +
                    ' ' +
                    SecurityIpTestInputs.IPV6)
                );
                System.assertEquals(
                    false,
                    safeIdentityText.contains(SecurityIpTestInputs.IPV4)
                );
                System.assertEquals(
                    false,
                    safeIdentityText.contains(SecurityIpTestInputs.IPV6)
                );
            } finally {
                SecurityLicenceAssignmentCaptureService.assignmentProvider = new SecurityLicenceAssignmentCaptureService.AssignmentProvider();
            }

            Security_Asset_Usage__c retainedRow = [
                SELECT UsageStatus__c
                FROM Security_Asset_Usage__c
                WHERE SecurityScan__c = :scan.Id
                LIMIT 1
            ];
            System.assertEquals('Unknown', retainedRow.UsageStatus__c);

            String captureDetailType = SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE;
            String expectedDetailType = SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE;
            Map<String, Security_Scan_Detail__c> summariesByType = new Map<String, Security_Scan_Detail__c>();
            for (Security_Scan_Detail__c detail : [
                SELECT DetailType__c, Status__c, Count__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
            ]) {
                summariesByType.put(detail.DetailType__c, detail);
            }
            System.assertEquals(
                'Incomplete',
                summariesByType.get(captureDetailType).Status__c
            );
            System.assertEquals(
                null,
                summariesByType.get(expectedDetailType).Count__c
            );
        }
    }

    @IsTest
    static void assignmentRowsFollowTheRetainedParentScanLifecycle() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'liclifecycle'
        );
        User assignee = createUser('licret');

        System.runAs(adminUser) {
            Security_Scan__c disposableScan = createScan(
                'Everything',
                'CAPTURE-CASCADE'
            );
            Security_Scan__c retainedBaselineScan = createScan(
                'Everything',
                'CAPTURE-BASELINE'
            );
            retainedBaselineScan.Preserve_From_Retention__c = true;
            Database.update(retainedBaselineScan, AccessLevel.SYSTEM_MODE);
            StubAssignmentProvider provider = new StubAssignmentProvider();
            provider.resultsByFamily.put(
                SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                resultOf(
                    new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>{
                        evidence(
                            PACKAGE_HOLDING_ONE,
                            assignee.Id,
                            'Retained User',
                            'retained@example.test',
                            true
                        )
                    },
                    false,
                    true
                )
            );
            SecurityLicenceAssignmentCaptureService.assignmentProvider = provider;

            try {
                for (
                    Security_Scan__c scanRecord : new List<Security_Scan__c>{
                        disposableScan,
                        retainedBaselineScan
                    }
                ) {
                    SecurityLicenceAssignmentCaptureService.capture(
                        scanRecord,
                        SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE,
                        new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                            holding(PACKAGE_HOLDING_ONE, 'Retained Package', 1)
                        }
                    );
                }
            } finally {
                SecurityLicenceAssignmentCaptureService.assignmentProvider = new SecurityLicenceAssignmentCaptureService.AssignmentProvider();
            }

            Database.delete(disposableScan, AccessLevel.SYSTEM_MODE);

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :disposableScan.Id
                ]
            );
            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :disposableScan.Id
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Asset_Usage__c
                    WHERE SecurityScan__c = :retainedBaselineScan.Id
                ]
            );
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :retainedBaselineScan.Id
                ]
            );
        }
    }

    private static void runBoundary999(String licenceFamily) {
        runBoundaryCaptureTest(
            licenceFamily,
            999,
            999,
            50000,
            false,
            999,
            'Complete',
            1000
        );
    }

    private static void runBoundary1000(String licenceFamily) {
        runBoundaryCaptureTest(
            licenceFamily,
            1000,
            1000,
            1000,
            true,
            1000,
            'Complete',
            1000
        );
    }

    private static void runBoundary1001(String licenceFamily) {
        runBoundaryCaptureTest(
            licenceFamily,
            1000,
            1001,
            50000,
            true,
            1000,
            'Incomplete',
            1001
        );
    }

    private static void runBoundaryCaptureTest(
        String licenceFamily,
        Integer safeCaptureCapacity,
        Integer sourcePopulation,
        Integer queryRowLimit,
        Boolean providerTruncated,
        Integer expectedRetainedRows,
        String expectedStatus,
        Integer expectedProviderRowLimit
    ) {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'lb' + familySeed(licenceFamily) + String.valueOf(sourcePopulation)
        );

        System.runAs(adminUser) {
            Security_Scan__c scan = createScan(
                'Everything',
                'CAPTURE-BOUND-' +
                    familySeed(licenceFamily) +
                    '-' +
                    String.valueOf(sourcePopulation)
            );
            Integer reserve = SecurityLicenceAssignmentCaptureService.getRequiredPostCaptureReserve(
                licenceFamily
            );
            System.assertEquals(
                expectedFamilyReserve(licenceFamily),
                reserve,
                licenceFamily +
                ' boundary capture must exercise its own post-capture reserve.'
            );
            assertBoundaryCapture(
                scan,
                licenceFamily,
                reserve,
                safeCaptureCapacity,
                sourcePopulation,
                queryRowLimit,
                providerTruncated,
                expectedRetainedRows,
                expectedStatus,
                expectedProviderRowLimit
            );
        }
    }

    private static void assertBoundaryCapture(
        Security_Scan__c scan,
        String licenceFamily,
        Integer reserve,
        Integer safeCaptureCapacity,
        Integer sourcePopulation,
        Integer queryRowLimit,
        Boolean providerTruncated,
        Integer expectedRetainedRows,
        String expectedStatus,
        Integer expectedProviderRowLimit
    ) {
        String holdingId = holdingIdForFamily(licenceFamily);
        StubAssignmentProvider assignmentStub = new StubAssignmentProvider();
        assignmentStub.resultsByFamily.put(
            licenceFamily,
            resultOf(
                buildEvidenceRows(holdingId, sourcePopulation),
                providerTruncated,
                true
            )
        );
        StubGovernorLimitProvider governor = new StubGovernorLimitProvider();
        governor.dmlRows = 10000 - reserve - 2 - safeCaptureCapacity;
        governor.queryLimit = queryRowLimit;
        StubPersistenceProvider persistence = new StubPersistenceProvider(
            governor
        );
        SecurityLicenceAssignmentCaptureService.assignmentProvider = assignmentStub;
        SecurityLicenceAssignmentCaptureService.governorLimitProvider = governor;
        SecurityLicenceAssignmentCaptureService.persistenceProvider = persistence;

        try {
            SecurityLicenceAssignmentCaptureService.CaptureOutcome outcome = SecurityLicenceAssignmentCaptureService.capture(
                scan,
                licenceFamily,
                new List<SecurityLicenceAssignmentCaptureService.HoldingInput>{
                    holding(
                        holdingId,
                        'Boundary ' + String.valueOf(sourcePopulation),
                        sourcePopulation
                    )
                }
            );
            System.assertEquals(expectedRetainedRows, outcome.retainedRowCount);
            System.assertEquals(
                expectedRetainedRows,
                persistence.assignmentRows.size()
            );
            System.assert(
                persistence.assignmentRows.size() <=
                SecurityLicenceAssignmentCaptureService.MAX_ASSIGNMENT_ROWS_PER_FAMILY,
                licenceFamily +
                ' must never retain more than the approved 1,000-row ceiling.'
            );
            System.assertEquals(
                expectedStatus,
                getCapturedSummary(persistence.summaryRows).Status__c
            );
            System.assertEquals(
                expectedRetainedRows,
                getCapturedSummary(persistence.summaryRows).Count__c
            );
            System.assertEquals(
                sourcePopulation,
                getExpectedSummary(persistence.summaryRows).Count__c,
                licenceFamily +
                ' must publish the observed expected count, never a fabricated one.'
            );
            System.assertEquals(
                licenceFamily,
                getCapturedSummary(persistence.summaryRows).ApiType__c
            );
            System.assertEquals(
                expectedProviderRowLimit,
                assignmentStub.lastRowLimit
            );
            assertSentinelNeverRetained(
                licenceFamily,
                persistence.assignmentRows,
                sourcePopulation,
                expectedRetainedRows
            );
        } finally {
            resetCaptureProviders();
        }
    }

    private static void assertSentinelNeverRetained(
        String licenceFamily,
        List<Security_Asset_Usage__c> retainedRows,
        Integer sourcePopulation,
        Integer expectedRetainedRows
    ) {
        if (sourcePopulation <= expectedRetainedRows) {
            return;
        }

        Set<String> retainedUserKeys = new Set<String>();

        for (Security_Asset_Usage__c retainedRow : retainedRows) {
            retainedUserKeys.add(String.valueOf(retainedRow.User__c).left(15));
        }

        for (
            Integer index = expectedRetainedRows + 1;
            index <= sourcePopulation;
            index++
        ) {
            System.assertEquals(
                false,
                retainedUserKeys.contains(
                    String.valueOf(boundaryUserId(index)).left(15)
                ),
                licenceFamily +
                    ' sentinel inspection row ' +
                    String.valueOf(index) +
                    ' must never become retained evidence.'
            );
        }
        System.assertEquals(
            expectedRetainedRows,
            retainedUserKeys.size(),
            licenceFamily +
            ' must retain exactly the assignments below the ceiling.'
        );
    }

    private static String holdingIdForFamily(String licenceFamily) {
        if (
            licenceFamily ==
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
        ) {
            return PACKAGE_HOLDING_ONE;
        }

        if (
            licenceFamily ==
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        ) {
            return PSL_HOLDING;
        }

        return USER_LICENCE_HOLDING;
    }

    private static Integer expectedFamilyReserve(String licenceFamily) {
        if (
            licenceFamily ==
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
        ) {
            return PACKAGE_FAMILY_RESERVE;
        }

        if (
            licenceFamily ==
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        ) {
            return PERMISSION_SET_FAMILY_RESERVE;
        }

        return SALESFORCE_USER_FAMILY_RESERVE;
    }

    private static String familySeed(String licenceFamily) {
        if (
            licenceFamily ==
            SecurityLicenceAssignmentCaptureService.FAMILY_PACKAGE
        ) {
            return 'PKG';
        }

        if (
            licenceFamily ==
            SecurityLicenceAssignmentCaptureService.FAMILY_PERMISSION_SET
        ) {
            return 'PSL';
        }

        return 'SFU';
    }

    private static List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence> buildEvidenceRows(
        String holdingId,
        Integer rowCount
    ) {
        List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence> rows = new List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence>();
        for (Integer index = 1; index <= rowCount; index++) {
            rows.add(
                evidence(
                    holdingId,
                    boundaryUserId(index),
                    'Boundary User ' + String.valueOf(index),
                    'boundary' + String.valueOf(index) + '@example.test',
                    true
                )
            );
        }
        return rows;
    }

    private static Id boundaryUserId(Integer index) {
        String paddedIndex = ('000000000000' + String.valueOf(index)).right(12);
        return Id.valueOf('005' + paddedIndex);
    }

    private static Security_Scan_Detail__c getCapturedSummary(
        List<Security_Scan_Detail__c> rows
    ) {
        return getSummaryByType(
            rows,
            SecurityLicenceAssignmentCaptureService.CAPTURE_DETAIL_TYPE
        );
    }

    private static Security_Scan_Detail__c getExpectedSummary(
        List<Security_Scan_Detail__c> rows
    ) {
        return getSummaryByType(
            rows,
            SecurityLicenceAssignmentCaptureService.EXPECTED_DETAIL_TYPE
        );
    }

    private static Security_Scan_Detail__c getSummaryByType(
        List<Security_Scan_Detail__c> rows,
        String detailType
    ) {
        for (Security_Scan_Detail__c row : rows) {
            if (row.DetailType__c == detailType) {
                return row;
            }
        }
        System.assert(false, 'Expected summary row type ' + detailType);
        return null;
    }

    private static void resetCaptureProviders() {
        SecurityLicenceAssignmentCaptureService.assignmentProvider = new SecurityLicenceAssignmentCaptureService.AssignmentProvider();
        SecurityLicenceAssignmentCaptureService.governorLimitProvider = new SecurityLicenceAssignmentCaptureService.GovernorLimitProvider();
        SecurityLicenceAssignmentCaptureService.persistenceProvider = new SecurityLicenceAssignmentCaptureService.PersistenceProvider();
    }

    private static SecurityLicenceAssignmentCaptureService.HoldingInput holding(
        String holdingId,
        String holdingName,
        Decimal expectedCount
    ) {
        SecurityLicenceAssignmentCaptureService.HoldingInput input = new SecurityLicenceAssignmentCaptureService.HoldingInput();
        input.holdingId = holdingId;
        input.holdingName = holdingName;
        input.expectedCount = expectedCount;
        return input;
    }

    private static SecurityLicenceAssignmentCaptureService.AssignmentEvidence evidence(
        String holdingId,
        Id userId,
        String displayName,
        String username,
        Boolean active
    ) {
        SecurityLicenceAssignmentCaptureService.AssignmentEvidence evidenceRow = new SecurityLicenceAssignmentCaptureService.AssignmentEvidence();
        evidenceRow.holdingId = holdingId;
        evidenceRow.assigneeUserId = userId;
        evidenceRow.displayName = displayName;
        evidenceRow.username = username;
        evidenceRow.active = active;
        return evidenceRow;
    }

    private static SecurityLicenceAssignmentCaptureService.CaptureQueryResult resultOf(
        List<SecurityLicenceAssignmentCaptureService.AssignmentEvidence> rows,
        Boolean truncated,
        Boolean available
    ) {
        SecurityLicenceAssignmentCaptureService.CaptureQueryResult result = new SecurityLicenceAssignmentCaptureService.CaptureQueryResult();
        result.rows = rows;
        result.truncated = truncated;
        result.available = available;
        return result;
    }

    private static Security_Scan__c createScan(
        String evidenceLevel,
        String correlationId
    ) {
        Security_Scan__c scan = new Security_Scan__c(
            ScanDate__c = Date.today(),
            ScanStatus__c = 'Running',
            ScanType__c = 'Manual',
            StartedAt__c = System.now(),
            RequestedBy__c = UserInfo.getUserId(),
            SourceOrgId__c = UserInfo.getOrganizationId(),
            SourceOrgName__c = 'Assignment Test Org',
            CorrelationId__c = correlationId,
            EffectiveEvidenceLevel__c = evidenceLevel,
            RetainUntil__c = Date.today().addDays(365)
        );
        SecurityObservatoryTestAccess.insertScan(scan);
        System.assertNotEquals(
            null,
            scan.Source_Org__c,
            'Licence capture fixtures must provide their own source-org lookup.'
        );
        System.assertNotEquals(
            null,
            scan.SourceOrgId__c,
            'Licence capture fixtures must provide their own source org id.'
        );
        System.assertNotEquals(
            null,
            scan.SourceOrgName__c,
            'Licence capture fixtures must provide their own source org name.'
        );
        return scan;
    }

    private static User createUser(String seed) {
        Profile profileRecord = [
            SELECT Id
            FROM Profile
            WHERE Id = :UserInfo.getProfileId()
            LIMIT 1
        ];
        String token = String.valueOf(Math.abs(Crypto.getRandomInteger()));
        User userRecord = new User(
            Alias = (seed + token).left(8),
            Email = seed + '+' + token + '@example.test',
            EmailEncodingKey = 'UTF-8',
            LastName = 'Assignment ' + token,
            LanguageLocaleKey = 'en_US',
            LocaleSidKey = 'en_GB',
            ProfileId = profileRecord.Id,
            TimeZoneSidKey = 'Europe/London',
            Username = seed + '.' + token + '@example.test'
        );
        Database.insert(userRecord, AccessLevel.SYSTEM_MODE);
        return userRecord;
    }
}
