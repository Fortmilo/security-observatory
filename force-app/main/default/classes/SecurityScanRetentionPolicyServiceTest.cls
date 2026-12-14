@IsTest
private class SecurityScanRetentionPolicyServiceTest {
    @IsTest
    static void compatibilityOverloadPreservesExistingRuntimeMatrix() {
        assertPolicy('Production', 'TopIssues', 3, true, true);
        assertPolicy('Production', 'Balanced', 3, true, true);
        assertPolicy('Production', 'Everything', 3, true, true);

        assertPolicy('Sandbox', 'TopIssues', 2, true, true);
        assertPolicy('Sandbox', 'Balanced', 2, true, true);
        assertPolicy('Sandbox', 'Everything', 1, false, true);

        assertPolicy('DeveloperEdition', 'TopIssues', 2, true, true);
        assertPolicy('DeveloperEdition', 'Balanced', 2, true, true);
        assertPolicy('DeveloperEdition', 'Everything', 1, false, true);

        assertPolicy('Unknown', 'TopIssues', 1, false, false);
        assertPolicy('Unknown', 'Balanced', 1, false, false);
    }

    @IsTest
    static void configurableResolverHonoursEveryValidAdministratorValue() {
        for (
            Integer configuredMaximum = 1;
            configuredMaximum <= 10;
            configuredMaximum++
        ) {
            for (
                String classification : new List<String>{
                    'Production',
                    'Sandbox',
                    'DeveloperEdition',
                    'Unknown'
                }
            ) {
                for (
                    String evidenceDetail : new List<String>{
                        'TopIssues',
                        'Balanced',
                        'Everything'
                    }
                ) {
                    if (
                        classification == 'Unknown' &&
                        evidenceDetail == 'Everything'
                    ) {
                        assertUnavailable(
                            SecurityScanRetentionPolicyService.resolve(
                                classification,
                                evidenceDetail,
                                configuredMaximum
                            )
                        );
                        continue;
                    }

                    Integer expectedCap = classification ==
                        'DeveloperEdition' &&
                        evidenceDetail == 'Everything'
                        ? 1
                        : configuredMaximum;
                    assertConfiguredPolicy(
                        classification,
                        evidenceDetail,
                        configuredMaximum,
                        expectedCap
                    );
                }
            }
        }
    }

    @IsTest
    static void rejectsUnknownEverythingWithoutFabricatingCaps() {
        SecurityScanRetentionPolicyService.RetentionPolicyResult result = SecurityScanRetentionPolicyService.resolve(
            'Unknown',
            'Everything',
            10
        );

        assertUnavailable(result);
        System.assertEquals('Unknown', result.classification);
        System.assertEquals('Everything', result.evidenceDetailLevel);
    }

    @IsTest
    static void rejectsNullBlankAndUnsupportedClassification() {
        for (
            String classification : new List<String>{
                null,
                '',
                '   ',
                'EnterpriseEdition',
                'production'
            }
        ) {
            assertUnavailable(
                SecurityScanRetentionPolicyService.resolve(
                    classification,
                    'TopIssues',
                    3
                )
            );
        }
    }

    @IsTest
    static void rejectsNullBlankAndUnsupportedEvidenceDetail() {
        for (
            String evidenceDetail : new List<String>{
                null,
                '',
                '   ',
                'Full',
                'balanced'
            }
        ) {
            assertUnavailable(
                SecurityScanRetentionPolicyService.resolve(
                    'Production',
                    evidenceDetail,
                    3
                )
            );
        }
    }

    @IsTest
    static void rejectsNullAndOutOfRangeConfiguredMaximums() {
        for (Integer configuredMaximum : new List<Integer>{ null, 0, 11 }) {
            assertUnavailable(
                SecurityScanRetentionPolicyService.resolve(
                    'Production',
                    'TopIssues',
                    configuredMaximum
                )
            );
        }
    }

    @IsTest
    static void validPoliciesAlwaysUseIndependentMaximumOneFailedCap() {
        System.assertEquals(
            1,
            SecurityScanRetentionPolicyService.getFailedTreeCap()
        );

        for (
            String classification : new List<String>{
                'Production',
                'Sandbox',
                'DeveloperEdition',
                'Unknown'
            }
        ) {
            for (
                String evidenceDetail : new List<String>{
                    'TopIssues',
                    'Balanced',
                    'Everything'
                }
            ) {
                SecurityScanRetentionPolicyService.RetentionPolicyResult result = SecurityScanRetentionPolicyService.resolve(
                    classification,
                    evidenceDetail,
                    10
                );

                if (result.available == true) {
                    System.assertEquals(1, result.failedTreeCap);
                    System.assertEquals(
                        result.completedTreeCap >= 2,
                        result.comparisonPairPossible
                    );
                }
            }
        }
    }

    @IsTest
    static void resolverIsPureAndHasNoExecutingOrgDependency() {
        Integer queriesBefore = Limits.getQueries();
        Integer dmlBefore = Limits.getDmlStatements();
        Integer calloutsBefore = Limits.getCallouts();

        SecurityScanRetentionPolicyService.RetentionPolicyResult first = SecurityScanRetentionPolicyService.resolve(
            ' Sandbox ',
            ' Balanced ',
            7
        );
        SecurityScanRetentionPolicyService.RetentionPolicyResult second = SecurityScanRetentionPolicyService.resolve(
            ' Sandbox ',
            ' Balanced ',
            7
        );

        System.assertEquals(JSON.serialize(first), JSON.serialize(second));
        System.assertEquals(queriesBefore, Limits.getQueries());
        System.assertEquals(dmlBefore, Limits.getDmlStatements());
        System.assertEquals(calloutsBefore, Limits.getCallouts());
    }

    private static void assertConfiguredPolicy(
        String classification,
        String evidenceDetail,
        Integer configuredMaximum,
        Integer completedCap
    ) {
        SecurityScanRetentionPolicyService.RetentionPolicyResult result = SecurityScanRetentionPolicyService.resolve(
            classification,
            evidenceDetail,
            configuredMaximum
        );

        System.assertEquals(true, result.available);
        System.assertEquals(classification, result.classification);
        System.assertEquals(evidenceDetail, result.evidenceDetailLevel);
        System.assertEquals(completedCap, result.completedTreeCap);
        System.assertEquals(1, result.failedTreeCap);
        System.assertEquals(completedCap >= 2, result.comparisonPairPossible);
        System.assertEquals(
            classification != 'Unknown',
            result.everythingAllowed
        );
        System.assertEquals(null, result.safeUnavailableReason);
    }

    private static void assertPolicy(
        String classification,
        String evidenceDetail,
        Integer completedCap,
        Boolean comparisonPairPossible,
        Boolean everythingAllowed
    ) {
        SecurityScanRetentionPolicyService.RetentionPolicyResult result = SecurityScanRetentionPolicyService.resolve(
            classification,
            evidenceDetail
        );

        System.assertEquals(true, result.available);
        System.assertEquals(classification, result.classification);
        System.assertEquals(evidenceDetail, result.evidenceDetailLevel);
        System.assertEquals(completedCap, result.completedTreeCap);
        System.assertEquals(1, result.failedTreeCap);
        System.assertEquals(
            comparisonPairPossible,
            result.comparisonPairPossible
        );
        System.assertEquals(everythingAllowed, result.everythingAllowed);
        System.assertEquals(null, result.safeUnavailableReason);
    }

    private static void assertUnavailable(
        SecurityScanRetentionPolicyService.RetentionPolicyResult result
    ) {
        System.assertEquals(false, result.available);
        System.assertEquals(null, result.completedTreeCap);
        System.assertEquals(null, result.failedTreeCap);
        System.assertEquals(false, result.comparisonPairPossible);
        System.assertEquals(false, result.everythingAllowed);
        System.assertEquals(
            true,
            result.safeUnavailableReason.contains(
                'could not be validated safely'
            )
        );
    }
}
