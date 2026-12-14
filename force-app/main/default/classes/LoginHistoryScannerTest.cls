@IsTest
private class LoginHistoryScannerTest {
    @IsTest
    static void capacityTrimRetainsRepresentativeEventAndAggregateFinding() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('loginhead');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('LOGIN-CAPACITY');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Everything'
            );
            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>{
                buildLogin(
                    null,
                    'a@example.test',
                    'Failed',
                    'Application',
                    'REST',
                    'GBR',
                    'TLS 1.2'
                )
            };
            for (Integer index = 0; index < 6; index++) {
                LoginHistoryScanner.testLoginRecords.add(
                    buildLogin(
                        null,
                        'z@example.test',
                        'Failed',
                        'Application',
                        'REST',
                        'GBR',
                        'TLS 1.2'
                    )
                );
            }
            LoginHistoryScanner.testSourceRecordLimitOverride =
                LoginHistoryScanner.testLoginRecords.size() - 1;
            try {
                Test.startTest();
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows =
                    Limits.getLimitDmlRows() -
                    Limits.getDmlRows() -
                    12;
                LoginHistoryScanner.scan(scan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan()
                );
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
                Test.stopTest();
            } finally {
                LoginHistoryScanner.testSourceRecordLimitOverride = null;
                SecurityScanDmlHeadroomService.testAdditionalUsedDmlRows = null;
                restoreProvider(originalProvider);
            }
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            List<Security_Scan_Detail__c> details = [
                SELECT DetailType__c, SubjectUsername__c, ApiType__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
            ];
            System.assertEquals(2, details.size());
            for (Security_Scan_Detail__c detail : details) {
                if (detail.DetailType__c == 'Login Event') {
                    System.assertEquals(
                        'a@example.test',
                        detail.SubjectUsername__c
                    );
                } else {
                    System.assertEquals(
                        'capacity_truncated',
                        detail.ApiType__c
                    );
                }
            }
        }
    }

    @IsTest
    static void nPlusOneSourceRowsAreTrimmedAndExactlyNIsNotTruncated() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('logincap');
        System.runAs(admin) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Everything'
            );
            Security_Scan__c overflowScan = createScan('LOGIN-NPLUS1');
            LoginHistoryScanner.testSourceRecordLimitOverride = 2;
            // R=28, T=21, D=1000: B=6 and A=floor(B/3)=2.
            LoginHistoryScanner.testRemainingQueryRowsSequence = new List<Integer>{
                29,
                28
            };
            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>{
                buildLogin(
                    null,
                    'one@example.test',
                    'Success',
                    'Application',
                    'REST',
                    'GBR',
                    'TLS 1.2'
                ),
                buildLogin(
                    null,
                    'two@example.test',
                    'Success',
                    'Application',
                    'REST',
                    'GBR',
                    'TLS 1.2'
                ),
                buildLogin(
                    null,
                    'three@example.test',
                    'Failed',
                    'Application',
                    'REST',
                    'GBR',
                    'TLS 1.2'
                )
            };
            try {
                LoginHistoryScanner.scan(overflowScan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    2,
                    metricValue(overflowScan.Id, 'logins.total_attempt_count')
                );

                Security_Scan__c exactScan = createScan('LOGIN-EXACT-N');
                LoginHistoryScanner.testLoginRecords.remove(2);
                LoginHistoryScanner.testRemainingQueryRowsSequence = new List<Integer>{
                    29,
                    28
                };
                LoginHistoryScanner.scan(exactScan.Id);
                System.assertEquals(
                    'source_visibility_limited',
                    LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    2,
                    metricValue(exactScan.Id, 'logins.total_attempt_count')
                );
                System.assertEquals(
                    0,
                    metricValue(exactScan.Id, 'logins.failed_count')
                );
                System.assert(
                    metricEvidence(exactScan.Id, 'logins.failed_count')
                        .contains(
                            'A zero count is not proof of zero organisation-wide exposure.'
                        )
                );
            } finally {
                LoginHistoryScanner.testSourceRecordLimitOverride = null;
                LoginHistoryScanner.testRemainingQueryRowsSequence = null;
                LoginHistoryScanner.testLoginRecords = null;
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void sourceAllowanceUsesPiecewiseBudgetAndCap() {
        // T=21 bounds eight output trigger rows (including five detail chunks),
        // the later Identity scan header, and the tooling preflight tail.
        System.assertEquals(
            0,
            LoginHistoryScanner.calculateSourceAllowance(21, 4, 100)
        );
        System.assertEquals(
            0,
            LoginHistoryScanner.calculateSourceAllowance(24, 4, 100)
        );
        System.assertEquals(
            1,
            LoginHistoryScanner.calculateSourceAllowance(25, 4, 100)
        );
        System.assertEquals(
            3,
            LoginHistoryScanner.calculateSourceAllowance(33, 4, 100)
        );
        System.assertEquals(
            4,
            LoginHistoryScanner.calculateSourceAllowance(34, 4, 100)
        );
        System.assertEquals(
            4,
            LoginHistoryScanner.calculateSourceAllowance(35, 4, 100)
        );
        System.assertEquals(
            2,
            LoginHistoryScanner.calculateSourceAllowance(35, 4, 2)
        );
    }

    @IsTest
    static void zeroSourceAllowanceDoesNotPersistFalseZeroEvidence() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('loginzero');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('LOGIN-ZERO-BUDGET');
            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>{
                buildLogin(
                    null,
                    'one@example.test',
                    'Failed',
                    'Application',
                    'REST',
                    'GBR',
                    'TLS 1.2'
                )
            };
            LoginHistoryScanner.testRemainingQueryRowsSequence = new List<Integer>{
                22,
                21
            };
            try {
                LoginHistoryScanner.scan(scan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE SecurityScan__c = :scan.Id
                    ]
                );

                Security_Scan__c noHeaderScan = createScan(
                    'LOGIN-NO-HEADER-BUDGET'
                );
                LoginHistoryScanner.testRemainingQueryRowsSequence = new List<Integer>{
                    0
                };
                LoginHistoryScanner.scan(noHeaderScan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE SecurityScan__c = :noHeaderScan.Id
                    ]
                );
            } finally {
                LoginHistoryScanner.testLoginRecords = null;
                LoginHistoryScanner.testRemainingQueryRowsSequence = null;
            }
        }
    }

    @IsTest
    static void sourceUsernameBudgetDefersAndOptionalEnrichmentRetainsSafeRows() {
        User admin = SecurityObservatoryTestAccess.createAdminUser(
            'loginenrich'
        );
        System.runAs(admin) {
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Everything'
            );
            LoginHistoryScanner.testSourceLogins = new List<LoginHistory>{
                (LoginHistory) JSON.deserialize(
                    JSON.serialize(
                        new Map<String, Object>{
                            'UserId' => admin.Id,
                            'LoginTime' => System.now(),
                            'Status' => 'Failed',
                            'LoginType' => 'Application',
                            'ApiType' => 'REST'
                        }
                    ),
                    LoginHistory.class
                )
            };
            try {
                Security_Scan__c usernameScan = createScan(
                    'LOGIN-USERNAME-BUDGET'
                );
                LoginHistoryScanner.testRemainingQueryRowsSequence = new List<Integer>{
                    26,
                    25,
                    0
                };
                LoginHistoryScanner.scan(usernameScan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Metric__c
                        WHERE SecurityScan__c = :usernameScan.Id
                    ]
                );

                Security_Scan__c detailScan = createScan('LOGIN-DETAIL-BUDGET');
                LoginHistoryScanner.testRemainingQueryRowsSequence = new List<Integer>{
                    26,
                    25,
                    25,
                    0
                };
                LoginHistoryScanner.scan(detailScan.Id);
                System.assertEquals(
                    'capacity_truncated',
                    LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan()
                );
                System.assertEquals(
                    2,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE SecurityScan__c = :detailScan.Id
                    ]
                );

                Security_Scan__c completeScan = createScan(
                    'LOGIN-ENRICHMENT-FITS'
                );
                LoginHistoryScanner.testRemainingQueryRowsSequence = new List<Integer>{
                    26,
                    25,
                    25,
                    25
                };
                LoginHistoryScanner.scan(completeScan.Id);
                System.assertEquals(
                    'source_visibility_limited',
                    LoginHistoryScanner.getSourceEvidenceReasonForCurrentScan()
                );
                Security_Scan_Detail__c detail = [
                    SELECT SubjectUsername__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :completeScan.Id
                    WITH USER_MODE
                    LIMIT 1
                ];
                System.assertEquals(admin.Username, detail.SubjectUsername__c);
            } finally {
                LoginHistoryScanner.testSourceLogins = null;
                LoginHistoryScanner.testRemainingQueryRowsSequence = null;
                restoreProvider(originalProvider);
            }
        }
    }

    @IsTest
    static void sourceInputsExcludeBothIpFamiliesFromPersistenceAndController() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('ippair');
        admin.LastName = 'Login ' + SecurityIpTestInputs.IPV4;
        update admin;
        System.runAs(admin) {
            Security_Scan__c scan = createScan('REQ049D-LoginHistory');
            scan.EffectiveEvidenceLevel__c = 'Everything';
            update scan;
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider original = applyProviderForExposure(
                'Everything'
            );
            LoginHistoryScanner.testSourceLogins = new List<LoginHistory>();
            for (
                String address : new List<String>{
                    SecurityIpTestInputs.IPV4,
                    SecurityIpTestInputs.IPV6
                }
            ) {
                LoginHistory input = (LoginHistory) JSON.deserialize(
                    JSON.serialize(
                        new Map<String, Object>{
                            'UserId' => admin.Id,
                            'SourceIp' => address,
                            'LoginTime' => System.now(),
                            'LoginType' => 'Application',
                            'Status' => 'Failed: ' +
                            SecurityIpTestInputs.pair(),
                            'Browser' => 'Browser ' +
                            SecurityIpTestInputs.pair(),
                            'Platform' => 'External ' +
                            SecurityIpTestInputs.pair(),
                            'Application' => 'Application ' +
                            SecurityIpTestInputs.pair(),
                            'ApiType' => 'REST',
                            'ApiVersion' => '67.0',
                            'CountryIso' => 'GBR',
                            'TlsProtocol' => 'TLS 1.2',
                            'CipherSuite' => 'TLS_AES_256_GCM_SHA384'
                        }
                    ),
                    LoginHistory.class
                );
                System.assertEquals(
                    address,
                    input.SourceIp,
                    'Deliberate source input must exercise the mapper.'
                );
                LoginHistoryScanner.testSourceLogins.add(input);
            }
            try {
                Test.startTest();
                LoginHistoryScanner.scan(scan.Id);
                Test.stopTest();
                System.assertEquals(
                    0,
                    [
                        SELECT COUNT()
                        FROM Security_Scan_Detail__c
                        WHERE
                            SecurityScan__c = :scan.Id
                            AND ApiType__c = 'capacity_truncated'
                    ],
                    'Normal retained evidence must not imply capacity truncation.'
                );
                List<Security_Metric__c> metrics = [
                    SELECT
                        MetricKey__c,
                        MetricLabel__c,
                        Evidence__c,
                        Recommendation__c,
                        NumberValue__c
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                List<Security_Finding__c> findings = [
                    SELECT
                        Title__c,
                        SourceRecordName__c,
                        Evidence__c,
                        Recommendation__c,
                        Review_Notes__c
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                List<Security_Scan_Detail__c> details = [
                    SELECT
                        SourceRecordName__c,
                        SubjectName__c,
                        Evidence__c,
                        Recommendation__c,
                        Status__c,
                        Application__c,
                        Browser__c,
                        Platform__c,
                        LoginType__c
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ];
                System.assert(
                    !metrics.isEmpty(),
                    'A populated metric output is required.'
                );
                System.assert(
                    !details.isEmpty(),
                    'A populated detail output is required.'
                );
                SecurityIpTestInputs.assertAbsent(metrics);
                SecurityIpTestInputs.assertAbsent(findings);
                SecurityIpTestInputs.assertAbsent(details);
                SecurityIpTestInputs.assertAbsent(
                    [
                        SELECT Summary__c, SourceOrgName__c
                        FROM Security_Scan__c
                        WHERE Id = :scan.Id
                        WITH USER_MODE
                    ]
                );
                SecurityObservatoryController.DashboardResponse dashboard = SecurityObservatoryController.getDashboardByScanId(
                    scan.Id
                );
                System.assertNotEquals(null, dashboard.latestScan);
                SecurityIpTestInputs.assertAbsent(dashboard);
                SecurityObservatoryController.PagedScanDetailResponse page = SecurityObservatoryController.getMetricDetailsPage(
                    scan.Id,
                    'logins.failed_count',
                    null,
                    null,
                    50
                );
                System.assertEquals(2, page.rows.size());
                System.assertEquals('available', page.availabilityState);
                SecurityIpTestInputs.assertAbsent(page);
            } finally {
                LoginHistoryScanner.testSourceLogins = null;
                restoreProvider(original);
            }
        }
    }

    @IsTest
    static void nullScanIdThrowsException() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Boolean exceptionThrown = false;

            Test.startTest();
            try {
                LoginHistoryScanner.scan(null);
            } catch (LoginHistoryScanner.LoginHistoryScannerException ex) {
                exceptionThrown = true;
                System.assert(
                    ex.getMessage().contains('Security Scan Id is required')
                );
            }
            Test.stopTest();

            System.assertEquals(true, exceptionThrown);
        }
    }

    @IsTest
    static void scanCreatesLoginMetricsAndFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-LOGIN-HISTORY');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Everything'
            );

            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>{
                buildLogin(
                    UserInfo.getUserId(),
                    UserInfo.getUserName(),
                    'Success',
                    'SAML Idp Initiated SSO',
                    null,
                    'GBR',
                    'TLS 1.2'
                ),
                buildLogin(
                    UserInfo.getUserId(),
                    UserInfo.getUserName(),
                    'Failed: Invalid Password',
                    'Remote Access 2.0',
                    'REST',
                    'GBR',
                    'TLS 1.2'
                ),
                buildLogin(
                    UserInfo.getUserId(),
                    UserInfo.getUserName(),
                    'Failed: Invalid Password',
                    'Application',
                    'SOAP',
                    null,
                    'TLS 1.0'
                )
            };

            try {
                Test.startTest();
                LoginHistoryScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND ApiType__c = 'capacity_truncated'
                ],
                'Normal retained evidence is not capacity truncation.'
            );

            Map<String, Decimal> metricsByKey = new Map<String, Decimal>();

            for (Security_Metric__c metricRecord : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                metricsByKey.put(
                    metricRecord.MetricKey__c,
                    metricRecord.NumberValue__c
                );
            }

            System.assertEquals(9, metricsByKey.size());
            System.assertEquals(
                3,
                metricsByKey.get('logins.total_attempt_count')
            );
            System.assertEquals(1, metricsByKey.get('logins.success_count'));
            System.assertEquals(2, metricsByKey.get('logins.failed_count'));
            System.assertEquals(
                1,
                metricsByKey.get('logins.unique_user_count')
            );
            System.assertEquals(
                1,
                metricsByKey.get('logins.users_with_failed_login_count')
            );
            System.assertEquals(
                2,
                metricsByKey.get('logins.api_attempt_count')
            );
            System.assertEquals(
                1,
                metricsByKey.get('logins.sso_attempt_count')
            );
            System.assertEquals(
                1,
                metricsByKey.get('logins.unknown_country_count')
            );
            System.assertEquals(1, metricsByKey.get('logins.legacy_tls_count'));

            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );

            List<Security_Scan_Detail__c> detailRows = [
                SELECT
                    SubjectUser__c,
                    SubjectUsername__c,
                    Count__c,
                    SourceObjectApiName__c,
                    SourceRecordId__c,
                    Browser__c,
                    Platform__c,
                    Application__c,
                    LoginType__c,
                    MetricKey__c,
                    Status__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
            ];

            System.assertEquals(4, detailRows.size());
            Integer eventRows = 0;
            Integer userRows = 0;
            for (Security_Scan_Detail__c detail : detailRows) {
                System.assertEquals(
                    UserInfo.getUserId(),
                    detail.SubjectUser__c
                );
                System.assertEquals(null, detail.SourceRecordId__c);
                System.assertEquals(null, detail.Browser__c);
                System.assertEquals(null, detail.Platform__c);
                System.assertEquals(null, detail.Application__c);
                System.assert(
                    detail.Evidence__c.contains(
                        'Raw IP and TLS details are not stored'
                    )
                );
                if (detail.MetricKey__c == 'logins.total_attempt_count')
                    eventRows++;
                if (detail.MetricKey__c == 'logins.unique_user_count') {
                    userRows++;
                    System.assertEquals(3, detail.Count__c);
                    System.assertEquals('Failed', detail.Status__c);
                }
            }
            System.assertEquals(3, eventRows);
            System.assertEquals(1, userRows);
        }
    }

    @IsTest
    static void successfulLoginRetainsEventAndUserSummaryWithoutFindings() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-LOGIN-HISTORY-SUCCESS');

            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>{
                buildLogin(
                    UserInfo.getUserId(),
                    UserInfo.getUserName(),
                    'Success',
                    'SAML Idp Initiated SSO',
                    null,
                    'GBR',
                    'TLS 1.2'
                )
            };

            Test.startTest();
            LoginHistoryScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                9,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            System.assertEquals(
                2,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
            Security_Scan_Detail__c userSummary = [
                SELECT DetailType__c, Status__c, Count__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'logins.unique_user_count'
                WITH USER_MODE
                LIMIT 1
            ];
            System.assertEquals(
                'Login User Summary',
                userSummary.DetailType__c
            );
            System.assertEquals('Success', userSummary.Status__c);
            System.assertEquals(1, userSummary.Count__c);
        }
    }

    @IsTest
    static void scanHandlesFailedLoginWithoutUserAndBlankTls() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-LOGIN-HISTORY-UNKNOWN');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Balanced'
            );

            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>{
                buildLogin(
                    null,
                    'unknown@example.test',
                    'Failed: Invalid Password',
                    'Application',
                    null,
                    'GBR',
                    null
                ),
                buildLogin(
                    null,
                    'unknown@example.test',
                    'Success',
                    'Application',
                    null,
                    'GBR',
                    'TLS 1.2'
                )
            };

            try {
                Test.startTest();
                LoginHistoryScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            Security_Scan_Detail__c detailRow = [
                SELECT
                    SubjectUser__c,
                    SubjectUsername__c,
                    Count__c,
                    Evidence__c,
                    SourceRecordId__c,
                    Browser__c,
                    Platform__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'logins.unique_user_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(null, detailRow.SubjectUser__c);
            System.assertEquals(
                'unknown@example.test',
                detailRow.SubjectUsername__c
            );
            System.assertEquals(2, detailRow.Count__c);
            System.assertEquals(
                1,
                metricValue(scan.Id, 'logins.unique_user_count')
            );
            System.assert(
                detailRow.Evidence__c.contains(
                    'Raw IP and TLS details are not stored'
                )
            );
            System.assertEquals(null, detailRow.SourceRecordId__c);
            System.assertEquals(null, detailRow.Browser__c);
            System.assertEquals(null, detailRow.Platform__c);
            System.assert(!detailRow.Evidence__c.contains('Test Browser'));
            System.assert(!detailRow.Evidence__c.contains('Test Platform'));

            Security_Metric__c legacyTlsMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'logins.legacy_tls_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(0, legacyTlsMetric.NumberValue__c);

            Security_Metric__c failedUserMetric = [
                SELECT NumberValue__c
                FROM Security_Metric__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'logins.users_with_failed_login_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(1, failedUserMetric.NumberValue__c);
        }
    }

    @IsTest
    static void sourceLoginWithoutUserIdKeepsEventWithoutInventingUsername() {
        User admin = SecurityObservatoryTestAccess.createAdminUser(
            'loginorphan'
        );
        System.runAs(admin) {
            Security_Scan__c scan = createScan('LOGIN-NULL-USER-SOURCE');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Balanced'
            );
            LoginHistoryScanner.testSourceLogins = new List<LoginHistory>{
                (LoginHistory) JSON.deserialize(
                    JSON.serialize(
                        new Map<String, Object>{
                            'LoginTime' => System.now(),
                            'Status' => 'Failed',
                            'LoginType' => 'Application',
                            'ApiType' => 'REST',
                            'TlsProtocol' => 'TLS 1.0'
                        }
                    ),
                    LoginHistory.class
                )
            };
            try {
                LoginHistoryScanner.scan(scan.Id);
            } finally {
                LoginHistoryScanner.testSourceLogins = null;
                restoreProvider(originalProvider);
            }
            System.assertEquals(
                1,
                metricValue(scan.Id, 'logins.total_attempt_count')
            );
            System.assertEquals(
                0,
                metricValue(scan.Id, 'logins.unique_user_count')
            );
            System.assertEquals(
                0,
                metricValue(scan.Id, 'logins.users_with_failed_login_count')
            );
            List<Security_Scan_Detail__c> rows = [
                SELECT
                    MetricKey__c,
                    DetailType__c,
                    SubjectUser__c,
                    SubjectUsername__c,
                    Status__c,
                    ApiType__c,
                    RiskLevel__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(1, rows.size());
            System.assertEquals(
                'logins.total_attempt_count',
                rows[0].MetricKey__c
            );
            System.assertEquals('Login Event', rows[0].DetailType__c);
            System.assertEquals(null, rows[0].SubjectUser__c);
            System.assertEquals(null, rows[0].SubjectUsername__c);
            System.assertEquals('Failed', rows[0].Status__c);
            System.assertEquals('API', rows[0].ApiType__c);
            System.assertEquals('High', rows[0].RiskLevel__c);
        }
    }

    @IsTest
    static void scanCanUseVisibleLoginHistoryWithoutInjectedRecords() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-LOGIN-HISTORY-COLLECT');
            LoginHistoryScanner.testLoginRecords = null;

            Test.startTest();
            LoginHistoryScanner.scan(scan.Id);
            Test.stopTest();

            System.assertEquals(
                9,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                ]
            );
        }
    }

    @IsTest
    static void topIssuesKeepsAllMetricsAndSharedDetails() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-LOGIN-HISTORY-TOP-ISSUES');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'TopIssues'
            );

            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>();
            for (Integer i = 0; i < 20; i++) {
                LoginHistoryScanner.testLoginRecords.add(
                    buildLogin(
                        UserInfo.getUserId(),
                        UserInfo.getUserName(),
                        'Failed: Invalid Password',
                        'Remote Access 2.0',
                        'REST',
                        'GBR',
                        'TLS 1.2'
                    )
                );
            }

            try {
                Test.startTest();
                LoginHistoryScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            System.assertEquals(
                0,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE
                        SecurityScan__c = :scan.Id
                        AND ApiType__c = 'capacity_truncated'
                ],
                'Top Issues policy retention is not capacity truncation.'
            );

            Map<String, Decimal> metricsByKey = new Map<String, Decimal>();
            for (Security_Metric__c metricRecord : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                metricsByKey.put(
                    metricRecord.MetricKey__c,
                    metricRecord.NumberValue__c
                );
            }

            System.assertEquals(9, metricsByKey.size());
            System.assertEquals(20, metricsByKey.get('logins.failed_count'));
            System.assertEquals(
                1,
                metricsByKey.get('logins.users_with_failed_login_count')
            );
            System.assertEquals(0, metricsByKey.get('logins.legacy_tls_count'));
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                21,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
        }
    }

    @IsTest
    static void balancedKeepsCanonicalEventClassification() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-LOGIN-HISTORY-BALANCED');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Balanced'
            );

            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>{
                buildLogin(
                    UserInfo.getUserId(),
                    UserInfo.getUserName(),
                    'Failed: Invalid Password',
                    'Application',
                    'SOAP',
                    'GBR',
                    'TLS 1.2'
                )
            };

            try {
                Test.startTest();
                LoginHistoryScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            Security_Scan_Detail__c detailRow = [
                SELECT
                    SourceRecordId__c,
                    Browser__c,
                    Platform__c,
                    Application__c,
                    LoginType__c,
                    ApiType__c,
                    CountryIso__c,
                    Evidence__c,
                    SensitiveDataRedacted__c
                FROM Security_Scan_Detail__c
                WHERE
                    SecurityScan__c = :scan.Id
                    AND MetricKey__c = 'logins.total_attempt_count'
                WITH USER_MODE
                LIMIT 1
            ];

            System.assertEquals(null, detailRow.SourceRecordId__c);
            System.assertEquals(null, detailRow.Browser__c);
            System.assertEquals(null, detailRow.Platform__c);
            System.assertEquals(null, detailRow.Application__c);
            System.assertEquals(null, detailRow.LoginType__c);
            System.assertEquals('API', detailRow.ApiType__c);
            System.assertEquals(null, detailRow.CountryIso__c);
            System.assertEquals(true, detailRow.SensitiveDataRedacted__c);
            System.assert(
                !detailRow.Evidence__c.contains(SecurityIpTestInputs.LOOPBACK)
            );
            System.assert(!detailRow.Evidence__c.contains('Test Browser'));
            System.assert(!detailRow.Evidence__c.contains('Test Platform'));
        }
    }

    @IsTest
    static void retainedLoginHistoryDetailsUseDeterministicSharedCap() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-LOGIN-HISTORY-DETAIL-CAP');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Balanced'
            );
            List<LoginHistoryScanner.LoginRecord> originalTestLoginRecords = LoginHistoryScanner.testLoginRecords;
            Integer originalDetailRowLimit = LoginHistoryScanner.testMaxDetailRowsOverride;

            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>();
            LoginHistoryScanner.testMaxDetailRowsOverride = 3;
            for (Integer index = 0; index < 5; index++) {
                String suffix = String.valueOf(index).leftPad(4, '0');
                LoginHistoryScanner.testLoginRecords.add(
                    buildLogin(
                        null,
                        'cap-user-' + suffix + '@example.test',
                        'Failed: Invalid Password',
                        'Application',
                        'SOAP',
                        'GBR',
                        'TLS 1.2'
                    )
                );
            }

            try {
                Test.startTest();
                LoginHistoryScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                LoginHistoryScanner.testLoginRecords = originalTestLoginRecords;
                LoginHistoryScanner.testMaxDetailRowsOverride = originalDetailRowLimit;
                restoreProvider(originalProvider);
            }

            List<Security_Scan_Detail__c> retainedDetails = [
                SELECT SubjectUsername__c, ScannerFamilyKey__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
                ORDER BY SubjectUsername__c ASC
            ];
            System.assertEquals(3, retainedDetails.size());
            System.assertEquals(
                'cap-user-0000@example.test',
                retainedDetails[0].SubjectUsername__c
            );
            System.assertEquals(
                'cap-user-0001@example.test',
                retainedDetails[retainedDetails.size() - 1].SubjectUsername__c
            );
            for (Security_Scan_Detail__c detail : retainedDetails) {
                System.assertEquals(
                    'login_history',
                    detail.ScannerFamilyKey__c
                );
            }
        }
    }

    @IsTest
    static void topIssuesRetainsLateCategoryAndFailedUserWithinSharedCap() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('loginrare');
        System.runAs(admin) {
            Security_Scan__c scan = createScan('LOGIN-RARE-CATEGORY');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'TopIssues'
            );
            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>();
            for (Integer index = 0; index < 27; index++) {
                LoginHistoryScanner.testLoginRecords.add(
                    buildLogin(
                        admin.Id,
                        admin.Username,
                        index < 23 ? 'Success' : 'Failed',
                        'Application',
                        null,
                        'GBR',
                        'TLS 1.2'
                    )
                );
            }
            LoginHistoryScanner.testLoginRecords.add(
                buildLogin(
                    admin.Id,
                    admin.Username,
                    'Failed',
                    'SAML SSO',
                    'REST',
                    null,
                    'TLS 1.0'
                )
            );
            try {
                LoginHistoryScanner.scan(scan.Id);
            } finally {
                LoginHistoryScanner.testLoginRecords = null;
                restoreProvider(originalProvider);
            }
            Map<String, Decimal> metricValues = new Map<String, Decimal>();
            for (Security_Metric__c metric : [
                SELECT MetricKey__c, NumberValue__c
                FROM Security_Metric__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ]) {
                metricValues.put(metric.MetricKey__c, metric.NumberValue__c);
            }
            System.assertEquals(9, metricValues.size());
            System.assertEquals(
                28,
                metricValues.get('logins.total_attempt_count')
            );
            System.assertEquals(23, metricValues.get('logins.success_count'));
            System.assertEquals(5, metricValues.get('logins.failed_count'));
            System.assertEquals(
                1,
                metricValues.get('logins.unique_user_count')
            );
            System.assertEquals(
                1,
                metricValues.get('logins.users_with_failed_login_count')
            );
            System.assertEquals(
                1,
                metricValues.get('logins.api_attempt_count')
            );
            System.assertEquals(
                1,
                metricValues.get('logins.sso_attempt_count')
            );
            System.assertEquals(
                1,
                metricValues.get('logins.unknown_country_count')
            );
            System.assertEquals(1, metricValues.get('logins.legacy_tls_count'));
            List<Security_Scan_Detail__c> details = [
                SELECT
                    DetailKey__c,
                    MetricKey__c,
                    DetailType__c,
                    SubjectUsername__c,
                    Status__c,
                    ApiType__c,
                    LoginType__c,
                    CountryIso__c,
                    RiskLevel__c,
                    Count__c,
                    SourceRecordId__c,
                    Evidence__c
                FROM Security_Scan_Detail__c
                WHERE SecurityScan__c = :scan.Id
                WITH USER_MODE
            ];
            System.assertEquals(25, details.size());
            Set<String> keys = new Set<String>();
            Set<String> retainedUserKeys = new Set<String>();
            Integer eventCount = 0;
            Integer userCount = 0;
            Boolean foundRareEvent = false;
            Boolean foundFailedUser = false;
            for (Security_Scan_Detail__c detail : details) {
                System.assert(
                    keys.add(detail.DetailKey__c),
                    'Canonical rows need distinct keys.'
                );
                if (detail.DetailType__c == 'Login User Summary') {
                    userCount++;
                    System.assert(
                        retainedUserKeys.add(detail.SubjectUsername__c),
                        'One summary per user.'
                    );
                    System.assertEquals(28, detail.Count__c);
                }
                if (detail.DetailType__c == 'Login Event')
                    eventCount++;
                System.assertEquals(null, detail.SourceRecordId__c);
                System.assert(!detail.Evidence__c.contains('TLS 1.0'));
                if (
                    detail.SubjectUsername__c == admin.Username &&
                    detail.ApiType__c == 'API' &&
                    detail.DetailType__c == 'Login Event'
                ) {
                    foundRareEvent = true;
                    System.assertEquals(
                        'logins.total_attempt_count',
                        detail.MetricKey__c
                    );
                    System.assertEquals('Failed', detail.Status__c);
                    System.assertEquals('API', detail.ApiType__c);
                    System.assertEquals('SSO', detail.LoginType__c);
                    System.assertEquals('Unknown', detail.CountryIso__c);
                    System.assertEquals('High', detail.RiskLevel__c);
                }
                if (
                    detail.SubjectUsername__c == admin.Username &&
                    detail.DetailType__c == 'Login User Summary'
                ) {
                    foundFailedUser = true;
                    System.assertEquals(
                        'logins.unique_user_count',
                        detail.MetricKey__c
                    );
                    System.assertEquals('Failed', detail.Status__c);
                }
            }
            System.assert(foundRareEvent);
            System.assert(foundFailedUser);
            System.assertEquals(24, eventCount);
            System.assertEquals(1, userCount);
        }
    }

    @IsTest
    static void aggregateFindingKeyIsStableAcrossScanDates() {
        User admin = SecurityObservatoryTestAccess.createAdminUser('loginkey');
        System.runAs(admin) {
            Security_Scan__c firstScan = createScan('LOGIN-STABLE-KEY-1');
            Security_Scan__c secondScan = createScan('LOGIN-STABLE-KEY-2');
            firstScan.ScanDate__c = Date.today().addDays(-2);
            secondScan.ScanDate__c = Date.today().addDays(-1);
            SecurityObservatoryTestAccess.updateRecord(firstScan);
            SecurityObservatoryTestAccess.updateRecord(secondScan);

            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Everything'
            );
            List<LoginHistoryScanner.LoginRecord> originalRecords = LoginHistoryScanner.testLoginRecords;
            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>{
                buildLogin(
                    null,
                    'stable-key@example.test',
                    'Failed',
                    'Application',
                    'SOAP',
                    'GBR',
                    'TLS 1.2'
                )
            };
            try {
                LoginHistoryScanner.scan(firstScan.Id);
                LoginHistoryScanner.scan(secondScan.Id);
            } finally {
                LoginHistoryScanner.testLoginRecords = originalRecords;
                restoreProvider(originalProvider);
            }

            List<Security_Finding__c> findings = [
                SELECT FindingKey__c, FindingFingerprint__c
                FROM Security_Finding__c
                WHERE
                    SecurityScan__c IN :new Set<Id>{
                        firstScan.Id,
                        secondScan.Id
                    }
                WITH USER_MODE
                ORDER BY SecurityScan__c
            ];
            System.assertEquals(2, findings.size());
            System.assertEquals(
                findings[0].FindingKey__c,
                findings[1].FindingKey__c
            );
            System.assertEquals(
                findings[0].FindingFingerprint__c,
                findings[1].FindingFingerprint__c
            );
            System.assertEquals(
                'login.failed_attempts_detected:' +
                EncodingUtil.convertToHex(
                        Crypto.generateDigest(
                            'SHA-256',
                            Blob.valueOf('login.failed_attempts_detected')
                        )
                    )
                    .left(24),
                findings[0].FindingKey__c
            );
        }
    }

    @IsTest
    static void invalidExposureFallsBackToTopIssuesForLoginStorage() {
        User observatoryTestUser = SecurityObservatoryTestAccess.createAdminUser(
            'scanadm'
        );
        System.runAs(observatoryTestUser) {
            Security_Scan__c scan = createScan('SEC-LOGIN-HISTORY-FALLBACK');
            SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = applyProviderForExposure(
                'Nope'
            );

            LoginHistoryScanner.testLoginRecords = new List<LoginHistoryScanner.LoginRecord>();
            for (Integer i = 0; i < 20; i++) {
                LoginHistoryScanner.testLoginRecords.add(
                    buildLogin(
                        UserInfo.getUserId(),
                        UserInfo.getUserName(),
                        'Failed: Invalid Password',
                        'Remote Access 2.0',
                        'REST',
                        'GBR',
                        'TLS 1.2'
                    )
                );
            }

            try {
                Test.startTest();
                LoginHistoryScanner.scan(scan.Id);
                Test.stopTest();
            } finally {
                restoreProvider(originalProvider);
            }

            System.assertEquals(
                9,
                [
                    SELECT COUNT()
                    FROM Security_Metric__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                1,
                [
                    SELECT COUNT()
                    FROM Security_Finding__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
            System.assertEquals(
                21,
                [
                    SELECT COUNT()
                    FROM Security_Scan_Detail__c
                    WHERE SecurityScan__c = :scan.Id
                    WITH USER_MODE
                ]
            );
        }
    }

    private class StubExposureSettingsProvider extends SecurityObservatoryExposurePolicy.ExposureSettingsProvider {
        private SecurityObservatorySettingsService.EffectiveSettings settings;

        StubExposureSettingsProvider(
            SecurityObservatorySettingsService.EffectiveSettings settings
        ) {
            this.settings = settings;
        }

        protected override SecurityObservatorySettingsService.EffectiveSettings getEffectiveSettings() {
            return settings;
        }
    }

    private static SecurityObservatoryExposurePolicy.ExposureSettingsProvider applyProviderForExposure(
        String exposureLevel
    ) {
        SecurityObservatorySettingsService.EffectiveSettings settings = new SecurityObservatorySettingsService.EffectiveSettings();
        settings.retentionCompletedScans = 4;
        settings.maxRetentionCompletedScans = 10;
        settings.preserveMonthlyBaseline = true;
        settings.scanCadence = 'Monthly';
        settings.exposureLevel = exposureLevel;
        settings.allowEverythingInProduction = false;
        settings.isActive = true;
        settings.isProduction = false;
        settings.configuredRecordFound = true;
        settings.usingFallback = false;
        settings.warnings = new List<String>();

        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider = SecurityObservatoryExposurePolicy.settingsProvider;
        SecurityObservatoryExposurePolicy.settingsProvider = new StubExposureSettingsProvider(
            settings
        );
        return originalProvider;
    }

    private static void restoreProvider(
        SecurityObservatoryExposurePolicy.ExposureSettingsProvider originalProvider
    ) {
        SecurityObservatoryExposurePolicy.settingsProvider = originalProvider;
    }

    private static Security_Scan__c createScan(String correlationId) {
        Security_Scan__c scan = new Security_Scan__c();
        scan.ScanDate__c = Date.today();
        scan.ScanStatus__c = 'Running';
        scan.ScanType__c = 'Manual';
        scan.StartedAt__c = System.now();
        scan.RequestedBy__c = UserInfo.getUserId();
        scan.SourceOrgId__c = UserInfo.getOrganizationId();
        scan.SourceOrgName__c = 'Test Org';
        scan.CorrelationId__c = correlationId;
        scan.Summary__c = 'Test scan.';
        scan.RetainUntil__c = Date.today().addDays(365);
        SecurityObservatoryTestAccess.insertScan(scan);
        return scan;
    }

    private static Decimal metricValue(Id scanId, String metricKey) {
        return [
            SELECT NumberValue__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId AND MetricKey__c = :metricKey
            WITH USER_MODE
            LIMIT 1
        ]
        .NumberValue__c;
    }

    private static String metricEvidence(Id scanId, String metricKey) {
        return [
            SELECT Evidence__c
            FROM Security_Metric__c
            WHERE SecurityScan__c = :scanId AND MetricKey__c = :metricKey
            WITH USER_MODE
            LIMIT 1
        ]
        .Evidence__c;
    }

    private static LoginHistoryScanner.LoginRecord buildLogin(
        Id userId,
        String username,
        String status,
        String loginType,
        String apiType,
        String countryIso,
        String tlsProtocol
    ) {
        LoginHistoryScanner.LoginRecord record = new LoginHistoryScanner.LoginRecord();
        record.userId = userId;
        record.username = username;
        record.loginTime = System.now();
        record.loginType = loginType;
        record.status = status;
        record.browser = 'Test Browser';
        record.platform = 'Test Platform';
        record.application = 'Test Application';
        record.apiType = apiType;
        record.apiVersion = '66.0';
        record.countryIso = countryIso;
        record.tlsProtocol = tlsProtocol;
        record.cipherSuite = 'TLS_AES_256_GCM_SHA384';
        return record;
    }
}
