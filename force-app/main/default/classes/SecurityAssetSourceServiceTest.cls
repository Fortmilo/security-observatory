@IsTest
private class SecurityAssetSourceServiceTest {
    @IsTest
    static void upsertSourcesCreatesAndUpdatesOneRecordPerKey() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'asrcadm'
        );

        System.runAs(adminUser) {
            SecurityAssetSourceService.SourceInput firstInput = new SecurityAssetSourceService.SourceInput();
            firstInput.assetSourceKey = 'LOCAL|ConnectedApplication|0SO_TEST';
            firstInput.sourceOrgId = UserInfo.getOrganizationId();
            firstInput.sourceOrgName = 'Test Org';
            firstInput.sourceOrgType = 'Sandbox';
            firstInput.sourceType = 'Connected App';
            firstInput.sourceObjectApiName = 'ConnectedApplication';
            firstInput.sourceRecordId = '0SO_TEST';
            firstInput.sourceRecordName = 'Test Connected App';
            firstInput.sourceDeveloperName = 'Test_Connected_App';
            firstInput.sourceStatus = 'Active';
            firstInput.snapshotHash = 'abc123';
            firstInput.evidence = 'Sanitised connected app source record.';
            firstInput.retainUntil = Date.today().addDays(365);

            Test.startTest();
            SecurityAssetSourceService.upsertSources(
                new List<SecurityAssetSourceService.SourceInput>{ firstInput }
            );
            Test.stopTest();

            List<Security_Asset_Source__c> createdRows = [
                SELECT
                    Id,
                    AssetSourceKey__c,
                    Source_Org__c,
                    SourceRecordName__c,
                    SourceType__c,
                    SourceObjectApiName__c,
                    SourceStatus__c,
                    SnapshotHash__c,
                    FirstSeenAt__c,
                    LastSeenAt__c
                FROM Security_Asset_Source__c
                WHERE AssetSourceKey__c = 'LOCAL|ConnectedApplication|0SO_TEST'
            ];

            System.assertEquals(
                1,
                createdRows.size(),
                'One source row should be created.'
            );
            System.assertNotEquals(
                null,
                createdRows[0].Source_Org__c,
                'Local asset sources should carry source org lookup context.'
            );
            System.assertEquals(
                'Test Connected App',
                createdRows[0].SourceRecordName__c
            );
            System.assertEquals('Connected App', createdRows[0].SourceType__c);
        }
    }

    @IsTest
    static void upsertSourcesUpdatesExistingRecordWithoutDuplicate() {
        User adminUser = SecurityObservatoryTestAccess.createAdminUser(
            'asrcadm'
        );

        System.runAs(adminUser) {
            SecurityAssetSourceService.SourceInput firstInput = new SecurityAssetSourceService.SourceInput();
            firstInput.assetSourceKey = 'LOCAL|ConnectedApplication|0SO_TEST_UPDATE';
            firstInput.sourceOrgId = UserInfo.getOrganizationId();
            firstInput.sourceOrgName = 'Test Org';
            firstInput.sourceOrgType = 'Sandbox';
            firstInput.sourceType = 'Connected App';
            firstInput.sourceObjectApiName = 'ConnectedApplication';
            firstInput.sourceRecordId = '0SO_TEST_UPDATE';
            firstInput.sourceRecordName = 'Initial Connected App';
            firstInput.sourceDeveloperName = 'Initial_Connected_App';
            firstInput.sourceStatus = 'Active';
            firstInput.snapshotHash = 'abc123';
            firstInput.evidence = 'Initial sanitised connected app source record.';
            firstInput.retainUntil = Date.today().addDays(365);

            SecurityAssetSourceService.upsertSources(
                new List<SecurityAssetSourceService.SourceInput>{ firstInput }
            );

            Id originalId = [
                SELECT Id
                FROM Security_Asset_Source__c
                WHERE
                    AssetSourceKey__c = 'LOCAL|ConnectedApplication|0SO_TEST_UPDATE'
                LIMIT 1
            ]
            .Id;

            SecurityAssetSourceService.SourceInput secondInput = new SecurityAssetSourceService.SourceInput();
            secondInput.assetSourceKey = 'LOCAL|ConnectedApplication|0SO_TEST_UPDATE';
            secondInput.sourceOrgId = UserInfo.getOrganizationId();
            secondInput.sourceOrgName = 'Test Org';
            secondInput.sourceOrgType = 'Sandbox';
            secondInput.sourceType = 'Connected App';
            secondInput.sourceObjectApiName = 'ConnectedApplication';
            secondInput.sourceRecordId = '0SO_TEST_UPDATE';
            secondInput.sourceRecordName = 'Renamed Connected App';
            secondInput.sourceDeveloperName = 'Initial_Connected_App';
            secondInput.sourceStatus = 'Active';
            secondInput.snapshotHash = 'def456';
            secondInput.evidence = 'Updated sanitised connected app source record.';
            secondInput.retainUntil = Date.today().addDays(365);

            Test.startTest();
            SecurityAssetSourceService.upsertSources(
                new List<SecurityAssetSourceService.SourceInput>{ secondInput }
            );
            Test.stopTest();

            List<Security_Asset_Source__c> updatedRows = [
                SELECT
                    Id,
                    AssetSourceKey__c,
                    SourceRecordName__c,
                    SnapshotHash__c
                FROM Security_Asset_Source__c
                WHERE
                    AssetSourceKey__c = 'LOCAL|ConnectedApplication|0SO_TEST_UPDATE'
            ];

            System.assertEquals(
                1,
                updatedRows.size(),
                'Upsert should not create duplicates.'
            );
            System.assertEquals(
                originalId,
                updatedRows[0].Id,
                'The same row should be updated.'
            );
            System.assertEquals(
                'Renamed Connected App',
                updatedRows[0].SourceRecordName__c
            );
            System.assertEquals('def456', updatedRows[0].SnapshotHash__c);
        }
    }

    @IsTest
    static void upsertSourcesIgnoresBlankKeys() {
        SecurityAssetSourceService.SourceInput blankInput = new SecurityAssetSourceService.SourceInput();
        blankInput.sourceType = 'Connected App';

        Test.startTest();
        SecurityAssetSourceService.upsertSources(
            new List<SecurityAssetSourceService.SourceInput>{ blankInput }
        );
        Test.stopTest();

        Integer createdCount = [
            SELECT COUNT()
            FROM Security_Asset_Source__c
        ];

        System.assertEquals(
            0,
            createdCount,
            'Blank keys should not create source records.'
        );
    }
}
