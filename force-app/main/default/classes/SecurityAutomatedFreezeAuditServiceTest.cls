@IsTest
private class SecurityAutomatedFreezeAuditServiceTest {
    @IsTest
    static void noMatchingRowsReturnsEmptyResponse() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-1),
                    'Viewed Setup Page',
                    null,
                    'Manage Users',
                    'Automated Process',
                    null
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(false, response.isUnavailable);
            System.assertEquals(0, response.rows.size());
            System.assertEquals(24, response.lookbackHours);
            System.assertEquals(
                'Live Setup Audit Trail view. No rows are stored. Source event cause is not inferred.',
                response.caveatMessage
            );
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void matchingAutomatedProcessFreezeRowReturnsSafeColumns() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-1),
                    'Froze user account for Example User',
                    null,
                    'Manage Users',
                    'Automated Process',
                    'automatedprocess@example.test'
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(1, response.rows.size());
            System.assertEquals('Automated Process', response.rows[0].user);
            System.assertEquals(
                'Froze user account for Example User',
                response.rows[0].action
            );
            System.assertEquals('Manage Users', response.rows[0].section);
            System.assertNotEquals(null, response.rows[0].observedAt);
            System.assert(response.rows[0].observedAtDisplay.contains('/'));
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void nonAutomatedProcessRowsAreExcluded() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-1),
                    'Froze user account for Example User',
                    null,
                    'Manage Users',
                    'Human Admin',
                    'human.admin@example.test'
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(0, response.rows.size());
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void nonFreezeAutomatedProcessRowsAreExcluded() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-1),
                    'Viewed Setup Page',
                    'General setup navigation',
                    'Manage Users',
                    'Automated Process',
                    null
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(0, response.rows.size());
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void rowsOlderThan24HoursAreExcluded() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-25),
                    'Froze user account for Example User',
                    null,
                    'Manage Users',
                    'Automated Process',
                    null
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(0, response.rows.size());
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void blankSectionFallsBackToUnknown() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-1),
                    'Froze user account for Example User',
                    null,
                    null,
                    'Automated Process',
                    null
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(1, response.rows.size());
            System.assertEquals('Unknown', response.rows[0].section);
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void resultIsCappedAt50Rows() {
        try {
            List<SecurityAutomatedFreezeAuditService.AuditSnapshot> snapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>();

            for (Integer index = 0; index < 55; index++) {
                snapshots.add(
                    buildSnapshot(
                        System.now().addMinutes(index * -1),
                        'Froze user account for User ' + index,
                        null,
                        'Manage Users',
                        'Automated Process',
                        null
                    )
                );
            }

            SecurityAutomatedFreezeAuditService.testAuditSnapshots = snapshots;

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(50, response.rows.size());
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void unavailableSourceDegradesResponse() {
        try {
            SecurityAutomatedFreezeAuditService.forceUnavailable = true;
            SecurityAutomatedFreezeAuditService.forcedUnavailableReason = 'Setup Audit Trail actor details are not safely available.';

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(true, response.isUnavailable);
            System.assertEquals(
                'Setup Audit Trail actor details are not safely available.',
                response.unavailableReason
            );
            System.assertEquals(0, response.rows.size());
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void blankUnavailableReasonFallsBackToDefaultMessage() {
        try {
            SecurityAutomatedFreezeAuditService.forceUnavailable = true;

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(true, response.isUnavailable);
            System.assertEquals(
                'Setup Audit Trail is not safely available.',
                response.unavailableReason
            );
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void unexpectedSourceFailureUsesSafeGenericMessage() {
        try {
            SecurityAutomatedFreezeAuditService.forceUnexpectedFailure = true;

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(true, response.isUnavailable);
            System.assertEquals(
                'Setup Audit Trail is temporarily unavailable.',
                response.unavailableReason
            );
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void serviceDoesNotPersistProjectEvidenceRows() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-1),
                    'Froze user account for Example User',
                    null,
                    'Manage Users',
                    'Automated Process',
                    null
                )
            };

            Integer scanCountBefore = [SELECT COUNT() FROM Security_Scan__c];
            Integer findingCountBefore = [
                SELECT COUNT()
                FROM Security_Finding__c
            ];
            Integer detailCountBefore = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
            ];
            Integer assetCountBefore = [SELECT COUNT() FROM Security_Asset__c];
            Integer dmlBefore = Limits.getDmlStatements();

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            Integer dmlAfter = Limits.getDmlStatements();
            Integer scanCountAfter = [SELECT COUNT() FROM Security_Scan__c];
            Integer findingCountAfter = [
                SELECT COUNT()
                FROM Security_Finding__c
            ];
            Integer detailCountAfter = [
                SELECT COUNT()
                FROM Security_Scan_Detail__c
            ];
            Integer assetCountAfter = [SELECT COUNT() FROM Security_Asset__c];

            System.assertEquals(1, response.rows.size());
            System.assertEquals(dmlBefore, dmlAfter);
            System.assertEquals(scanCountBefore, scanCountAfter);
            System.assertEquals(findingCountBefore, findingCountAfter);
            System.assertEquals(detailCountBefore, detailCountAfter);
            System.assertEquals(assetCountBefore, assetCountAfter);
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void displayTextCanProvideFreezeActionWhenActionIsBlank() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-1),
                    null,
                    'Froze user account for Example User',
                    'Manage Users',
                    'Automated Process',
                    null
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(1, response.rows.size());
            System.assertEquals(
                'Froze user account for Example User',
                response.rows[0].action
            );
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void combinedFreezeSignalUsesSafeActionFallbackAndSkipsDisallowedSections() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addMinutes(-5),
                    'Freeze',
                    'user account for Ada Lovelace',
                    'Manage Users',
                    null,
                    'automatedprocess@example.test'
                ),
                buildSnapshot(
                    System.now().addMinutes(-10),
                    'Freeze',
                    'user account for Grace Hopper',
                    'Session Settings',
                    'Automated Process',
                    null
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            System.assertEquals(1, response.rows.size());
            System.assertEquals('Automated Process', response.rows[0].user);
            System.assertEquals('Freeze', response.rows[0].action);
            System.assertEquals('Manage Users', response.rows[0].section);
            System.assertNotEquals(null, response.generatedAt);
            System.assertNotEquals(null, response.generatedAtDisplay);
            System.assertEquals(
                'Live Setup Audit Trail view. No rows are stored. Source event cause is not inferred.',
                response.caveatMessage
            );
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void sensitiveTokensSessionsAndCertificatesAreRedacted() {
        try {
            SecurityAutomatedFreezeAuditService.testAuditSnapshots = new List<SecurityAutomatedFreezeAuditService.AuditSnapshot>{
                buildSnapshot(
                    System.now().addHours(-1),
                    'Freeze user access_token session_id password private_key',
                    '-----BEGIN CERTIFICATE-----sensitive-----END CERTIFICATE-----', // sensitive-data-scan: ignore
                    'Manage Users',
                    'Automated Process',
                    null
                )
            };

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();
            String serialisedResponse = JSON.serialize(response).toLowerCase();

            System.assertEquals(-1, serialisedResponse.indexOf('access_token'));
            System.assertEquals(-1, serialisedResponse.indexOf('session_id'));
            System.assertEquals(-1, serialisedResponse.indexOf('password'));
            System.assertEquals(
                -1,
                serialisedResponse.indexOf('begin certificate')
            );
            System.assertEquals(-1, serialisedResponse.indexOf('private_key'));
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void unavailableReasonRedactsSensitiveTextAndCapsLength() {
        try {
            SecurityAutomatedFreezeAuditService.forceUnavailable = true;
            SecurityAutomatedFreezeAuditService.forcedUnavailableReason =
                ' refresh_token client_secret password private_key ' +
                '-----BEGIN PRIVATE KEY-----sensitive-----END PRIVATE KEY----- ' + // sensitive-data-scan: ignore
                'This explanatory fallback message should remain sanitised and capped to the safe display length for the live audit trail warning. ' +
                'Additional filler text keeps the value long enough to prove the 255-character limit still holds without surfacing the original sensitive terms.';

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();
            String normalisedReason = String.valueOf(response.unavailableReason)
                .toLowerCase();

            System.assertEquals(true, response.isUnavailable);
            System.assertEquals(255, response.unavailableReason.length());
            System.assert(normalisedReason.contains('[redacted]'));
            System.assertEquals(-1, normalisedReason.indexOf('refresh_token'));
            System.assertEquals(-1, normalisedReason.indexOf('client_secret'));
            System.assertEquals(-1, normalisedReason.indexOf('password'));
            System.assertEquals(-1, normalisedReason.indexOf('private_key'));
            System.assertEquals(
                -1,
                normalisedReason.indexOf('begin private key')
            );
            System.assertEquals(
                -1,
                normalisedReason.indexOf('end private key')
            );
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    @IsTest
    static void realSourceFallbackRemainsReadOnly() {
        try {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
            Integer dmlBefore = Limits.getDmlStatements();

            SecurityAutomatedFreezeAuditService.AutomatedFreezeAuditResponse response = SecurityAutomatedFreezeAuditService.getAutomatedFreezeAuditRows();

            Integer dmlAfter = Limits.getDmlStatements();

            System.assertEquals(dmlBefore, dmlAfter);
            System.assertNotEquals(null, response);
            System.assertEquals(
                false,
                response.isUnavailable,
                'The live dynamic Setup Audit Trail query must execute successfully.'
            );
            System.assertNotEquals(null, response.rows);
            System.assertEquals(
                'Live Setup Audit Trail view. No rows are stored. Source event cause is not inferred.',
                response.caveatMessage
            );
            System.assertEquals(24, response.lookbackHours);
        } finally {
            SecurityAutomatedFreezeAuditService.resetTestOverrides();
        }
    }

    private static SecurityAutomatedFreezeAuditService.AuditSnapshot buildSnapshot(
        Datetime createdDate,
        String action,
        String displayText,
        String section,
        String createdByName,
        String createdByUsername
    ) {
        SecurityAutomatedFreezeAuditService.AuditSnapshot snapshot = new SecurityAutomatedFreezeAuditService.AuditSnapshot();
        snapshot.createdDate = createdDate;
        snapshot.action = action;
        snapshot.displayText = displayText;
        snapshot.section = section;
        snapshot.createdByName = createdByName;
        snapshot.createdByUsername = createdByUsername;
        return snapshot;
    }
}
