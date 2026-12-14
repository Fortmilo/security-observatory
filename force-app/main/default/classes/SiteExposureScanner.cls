public inherited sharing class SiteExposureScanner {
    private static final String SITE_SECTION = 'Sites';
    private static final String EXPERIENCE_CLOUD_SECTION = 'Experience Cloud';
    private static final String SITE_OBJECT = 'Site';
    private static final String NETWORK_OBJECT = 'Network';
    private static final String SITE_TOTAL_METRIC_KEY = 'site.total_count';
    private static final String SITE_ACTIVE_METRIC_KEY = 'site.active_count';
    private static final String SITE_INACTIVE_METRIC_KEY = 'site.inactive_count';
    private static final String SITE_PUBLIC_EXPOSURE_METRIC_KEY = 'site.public_exposure_count';
    private static final String NETWORK_TOTAL_METRIC_KEY = 'experiencecloud.network_count';
    private static final String NETWORK_ACTIVE_METRIC_KEY = 'experiencecloud.active_network_count';
    private static final String ACTIVE_PUBLIC_SITE_RULE_KEY = 'site.active_public';
    private static final String GUEST_PROFILE_SITE_RULE_KEY = 'site.guest_profile_exposure';
    private static final String ACTIVE_NETWORK_RULE_KEY = 'experiencecloud.active_network';
    private static final String SITE_SOURCE_COVERAGE_GAP_METRIC_KEY = 'site.source_coverage_gap';
    private static final String NETWORK_SOURCE_COVERAGE_GAP_METRIC_KEY = 'experiencecloud.source_coverage_gap';
    private static final String SOURCE_QUERY_FAILED_REASON = 'source_query_failed';
    private static final String SOURCE_QUERY_UNAVAILABLE_REASON = 'source_query_unavailable';
    private static final String SOURCE_NOT_EXPOSED_REASON = 'source_not_exposed';
    private static final String SOURCE_VISIBILITY_LIMITED_REASON = 'source_visibility_limited';
    private static final String COVERAGE_LIMITED_REASON = 'coverage_limited';
    private static final Set<String> SAFE_COVERAGE_REASON_CODES = new Set<String>{
        SOURCE_QUERY_FAILED_REASON,
        SOURCE_QUERY_UNAVAILABLE_REASON,
        SOURCE_NOT_EXPOSED_REASON,
        'source_unavailable',
        SOURCE_VISIBILITY_LIMITED_REASON,
        COVERAGE_LIMITED_REASON
    };
    private static final String SITE_SOURCE_AVAILABLE_EVIDENCE = 'Salesforce Site inventory counts were observed from the Site source. Guest usernames, guest user IDs, query strings, fragments, tokens, session identifiers, secrets and raw sensitive URLs are not stored.';
    private static final String SITE_SOURCE_UNAVAILABLE_EVIDENCE = 'The Salesforce Site source was unavailable for this scan, so no Site count was observed.';
    private static final String SITE_SOURCE_UNAVAILABLE_RECOMMENDATION = 'Check Salesforce Site source visibility and access, rerun the scan, and review Site exposure manually in Salesforce Setup.';
    private static final String GUEST_ENRICHMENT_LIMITED_EVIDENCE = 'Salesforce Site inventory counts were observed, but guest-profile enrichment was incomplete for this scan.';
    private static final String GUEST_ENRICHMENT_LIMITED_RECOMMENDATION = 'Check guest-profile source visibility and access, rerun the scan, and review Site guest access manually in Salesforce Setup.';
    private static final String NETWORK_SOURCE_AVAILABLE_EVIDENCE = 'Experience Cloud network counts were observed from the Network source. Query strings, fragments, tokens, session identifiers, secrets and raw sensitive URLs are not stored.';
    private static final String NETWORK_NATIVE_SOURCE_AVAILABLE_EVIDENCE = 'Experience Cloud site inventory was observed through Salesforce Connect API. Query strings, fragments, tokens, session identifiers, secrets and raw sensitive URLs are not stored.';
    private static final String NETWORK_SOURCE_UNAVAILABLE_EVIDENCE = 'The Experience Cloud Network source was unavailable for this scan, so no Network count was observed.';
    private static final String NETWORK_SOURCE_UNAVAILABLE_RECOMMENDATION = 'Check Experience Cloud Network source visibility and access, rerun the scan, and review Experience Cloud exposure manually in Salesforce Setup.';
    private static final String NETWORK_SOURCE_NOT_EXPOSED_EVIDENCE = 'Salesforce did not expose the Experience Cloud Network source to this Apex runtime in this org at scan time, so Network inventory was not assessed. This is not a zero result or a scan failure.';
    private static final String NETWORK_SOURCE_NOT_EXPOSED_RECOMMENDATION = 'No scanner remediation is required. Review Experience Cloud availability manually in Salesforce Setup if this org is expected to expose the Network source.';
    private static final Integer MAX_ROWS_PER_SOURCE = 5000;
    private static final Integer MAX_DETAIL_ROWS = 3000;
    private static final Integer MAX_FINDINGS = 1000;

    @TestVisible
    private static ExposureData testExposureData;

    @TestVisible
    private interface ExposureSourceProvider {
        Set<String> getFieldNames(String objectApiName);
        List<Map<String, Object>> queryRows(
            String objectApiName,
            List<String> selectedFields
        );
        List<NetworkRecord> queryExperienceCloudCommunities();
        Map<Id, String> queryGuestProfileNames(Set<Id> guestUserIds);
    }

    private with sharing class DatabaseExposureSourceProvider implements ExposureSourceProvider {
        public Set<String> getFieldNames(String objectApiName) {
            Map<String, Schema.SObjectType> objectMap = Schema.getGlobalDescribe();

            if (!objectMap.containsKey(objectApiName)) {
                return null;
            }

            return objectMap
                .get(objectApiName)
                .getDescribe()
                .fields.getMap()
                .keySet();
        }

        public List<Map<String, Object>> queryRows(
            String objectApiName,
            List<String> selectedFields
        ) {
            String queryText =
                'SELECT ' +
                String.join(selectedFields, ', ') +
                ' FROM ' +
                objectApiName +
                ' LIMIT ' +
                MAX_ROWS_PER_SOURCE;
            List<Map<String, Object>> mappedRows = new List<Map<String, Object>>();

            for (
                SObject queriedRow : Database.queryWithBinds(
                    queryText,
                    new Map<String, Object>(),
                    AccessLevel.USER_MODE
                )
            ) {
                Map<String, Object> mappedRow = new Map<String, Object>();

                for (String selectedField : selectedFields) {
                    mappedRow.put(selectedField, queriedRow.get(selectedField));
                }

                mappedRows.add(mappedRow);
            }

            return mappedRows;
        }

        public Map<Id, String> queryGuestProfileNames(Set<Id> guestUserIds) {
            Map<Id, String> profileByUserId = new Map<Id, String>();

            for (User userRecord : [
                SELECT Id, Profile.Name
                FROM User
                WHERE Id IN :guestUserIds
                WITH USER_MODE
            ]) {
                profileByUserId.put(
                    userRecord.Id,
                    userRecord.Profile == null
                        ? 'Profile not captured'
                        : userRecord.Profile.Name
                );
            }

            return profileByUserId;
        }

        public List<NetworkRecord> queryExperienceCloudCommunities() {
            ConnectApi.CommunityPage communityPage = ConnectApi.Communities.getCommunities();
            if (
                communityPage == null ||
                communityPage.total == null ||
                communityPage.total < 0 ||
                communityPage.communities == null ||
                communityPage.total != communityPage.communities.size()
            ) {
                return null;
            }

            List<NetworkRecord> records = new List<NetworkRecord>();
            for (ConnectApi.Community community : communityPage.communities) {
                if (community == null) {
                    return null;
                }

                NetworkRecord record = new NetworkRecord();
                record.networkId = sanitiseText(community.id);
                record.name = sanitiseText(community.name);
                record.status = community.status == null
                    ? null
                    : sanitiseText(String.valueOf(community.status));
                record.urlPathPrefix = community.urlPathPrefix;
                records.add(record);
            }
            return records;
        }
    }

    @TestVisible
    private static ExposureSourceProvider exposureSourceProvider = new DatabaseExposureSourceProvider();

    public class SiteExposureScannerException extends Exception {
    }

    public class ExposureData {
        public List<SiteRecord> sites = new List<SiteRecord>();
        public List<NetworkRecord> networks = new List<NetworkRecord>();
        public List<String> selectedSiteFields = new List<String>();
        public List<String> selectedNetworkFields = new List<String>();
        public Boolean siteAcquisitionSucceeded = true;
        public String siteCoverageReasonCode;
        public Boolean networkAcquisitionSucceeded = true;
        public Boolean networkAcquiredFromNativeCommunities = false;
        public String networkCoverageReasonCode;
        public Boolean guestEnrichmentAttempted = false;
        public Boolean guestEnrichmentSucceeded = true;
        public String guestCoverageReasonCode;
    }

    public class SiteRecord {
        public String siteId;
        public String name;
        public String masterLabel;
        public String status;
        public Boolean isActive;
        public String subdomain;
        public String urlPathPrefix;
        public String siteType;
        public String guestUserId;
        public String guestProfileName;
        public String createdDate;
    }

    public class NetworkRecord {
        public String networkId;
        public String name;
        public String status;
        public String urlPathPrefix;
        public String createdDate;
    }

    private class ExposureSummary {
        Integer siteTotalCount = 0;
        Integer siteActiveCount = 0;
        Integer siteInactiveCount = 0;
        Integer sitePublicExposureCount = 0;
        Integer networkCount = 0;
        Integer activeNetworkCount = 0;
    }

    private class SiteDerivedValues {
        SiteRecord site;
        Boolean isActive;
        Boolean hasGuestExposure;
        String ruleKey;
        String sourceFingerprint;
        String findingFingerprint;
        String findingKey;
        String sourceName;
        String status;
        String locationSummary;
        String guestSummary;
        String category;
        String riskLevel;
        String evidence;
        String recommendation;
    }

    private class NetworkDerivedValues {
        NetworkRecord network;
        Boolean isActive;
        String sourceFingerprint;
        String findingFingerprint;
        String findingKey;
        String sourceName;
        String status;
        String locationSummary;
        String riskLevel;
        String evidence;
        String recommendation;
    }

    private class DetailInsertResult {
        Integer rowsInserted = 0;
        Map<SiteRecord, SiteDerivedValues> siteValuesByRecord = new Map<SiteRecord, SiteDerivedValues>();
        Map<NetworkRecord, NetworkDerivedValues> networkValuesByRecord = new Map<NetworkRecord, NetworkDerivedValues>();
    }

    public static void scan(Id securityScanId) {
        if (securityScanId == null) {
            throw new SiteExposureScannerException(
                'Security Scan Id is required.'
            );
        }

        Security_Scan__c scanRecord = [
            SELECT
                Id,
                ScanDate__c,
                CorrelationId__c,
                RetainUntil__c,
                Source_Org__c
            FROM Security_Scan__c
            WHERE Id = :securityScanId
            WITH USER_MODE
            LIMIT 1
        ];

        Date scanDate = scanRecord.ScanDate__c == null
            ? Date.today()
            : scanRecord.ScanDate__c;
        ExposureData data = getExposureData(
            securityScanId,
            scanRecord.CorrelationId__c
        );
        ExposureSummary summary = buildSummary(data);
        Integer metricsInserted = insertMetrics(
            securityScanId,
            scanDate,
            summary,
            data
        );
        DetailInsertResult detailResult = insertDetailRows(
            scanRecord,
            scanDate,
            data
        );
        Integer findingsInserted = insertFindings(
            securityScanId,
            scanDate,
            data,
            detailResult
        );

        if (hasCoverageGap(data)) {
            SecurityObservatoryLogger.warning(
                'SiteExposureScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Site Exposure scanner completed with limited source coverage.'
            );
        } else {
            SecurityObservatoryLogger.info(
                'SiteExposureScanner',
                securityScanId,
                scanRecord.CorrelationId__c,
                'Site Exposure scanner completed. Sites=' +
                    summary.siteTotalCount +
                    '; ActiveSites=' +
                    summary.siteActiveCount +
                    '; PublicExposure=' +
                    summary.sitePublicExposureCount +
                    '; Networks=' +
                    summary.networkCount +
                    '; ActiveNetworks=' +
                    summary.activeNetworkCount +
                    '; MetricsInserted=' +
                    metricsInserted +
                    '; DetailRowsInserted=' +
                    detailResult.rowsInserted +
                    '; FindingsInserted=' +
                    findingsInserted
            );
        }
    }

    private static ExposureData getExposureData(
        Id securityScanId,
        String correlationId
    ) {
        if (Test.isRunningTest() && testExposureData != null) {
            return testExposureData;
        }

        ExposureData data = new ExposureData();
        data.siteAcquisitionSucceeded = false;
        data.networkAcquisitionSucceeded = false;
        data.guestEnrichmentSucceeded = false;

        Set<String> siteFieldNames;

        try {
            siteFieldNames = exposureSourceProvider.getFieldNames(SITE_OBJECT);
        } catch (Exception ex) {
            data.siteCoverageReasonCode = SOURCE_VISIBILITY_LIMITED_REASON;
            logSourceFailure(
                securityScanId,
                correlationId,
                'Site source field discovery failed.',
                ex
            );
        }

        if (siteFieldNames != null) {
            if (hasSafeIdField(siteFieldNames)) {
                try {
                    data.sites = querySites(data, siteFieldNames);
                    data.siteAcquisitionSucceeded = true;
                } catch (Exception ex) {
                    data.sites.clear();
                    data.siteCoverageReasonCode = SOURCE_QUERY_FAILED_REASON;
                    logSourceFailure(
                        securityScanId,
                        correlationId,
                        'Site source query failed.',
                        ex
                    );
                }
            } else {
                data.siteCoverageReasonCode = SOURCE_QUERY_UNAVAILABLE_REASON;
            }
        }

        if (data.siteAcquisitionSucceeded) {
            enrichGuestProfileSummaries(data, securityScanId, correlationId);
        } else {
            data.guestEnrichmentSucceeded = true;
        }

        Set<String> networkFieldNames;
        try {
            networkFieldNames = exposureSourceProvider.getFieldNames(
                NETWORK_OBJECT
            );
        } catch (Exception ex) {
            data.networkCoverageReasonCode = SOURCE_VISIBILITY_LIMITED_REASON;
            logSourceFailure(
                securityScanId,
                correlationId,
                'Experience Cloud Network field discovery failed.',
                ex
            );
        }

        if (networkFieldNames != null) {
            if (hasSafeIdField(networkFieldNames)) {
                try {
                    data.networks = queryNetworks(data, networkFieldNames);
                    data.networkAcquisitionSucceeded = true;
                } catch (Exception ex) {
                    data.networks.clear();
                    data.networkCoverageReasonCode = SOURCE_QUERY_FAILED_REASON;
                    logSourceFailure(
                        securityScanId,
                        correlationId,
                        'Experience Cloud Network query failed.',
                        ex
                    );
                }
            } else {
                data.networkCoverageReasonCode = SOURCE_QUERY_UNAVAILABLE_REASON;
            }
        } else if (String.isBlank(data.networkCoverageReasonCode)) {
            try {
                List<NetworkRecord> communities = exposureSourceProvider.queryExperienceCloudCommunities();
                if (communities != null) {
                    data.networks = communities;
                    data.networkAcquisitionSucceeded = true;
                    data.networkAcquiredFromNativeCommunities = true;
                } else {
                    data.networkCoverageReasonCode = SOURCE_NOT_EXPOSED_REASON;
                }
            } catch (Exception ex) {
                data.networks.clear();
                data.networkCoverageReasonCode = SOURCE_NOT_EXPOSED_REASON;
                logSourceFailure(
                    securityScanId,
                    correlationId,
                    'Experience Cloud native inventory fallback was unavailable.',
                    ex
                );
            }
        }

        return data;
    }

    private static List<SiteRecord> querySites(
        ExposureData data,
        Set<String> fieldNames
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        addFieldIfAvailable(selectedFields, fieldNames, 'Name');
        addFieldIfAvailable(selectedFields, fieldNames, 'MasterLabel');
        addFieldIfAvailable(selectedFields, fieldNames, 'Status');
        addFieldIfAvailable(selectedFields, fieldNames, 'IsActive');
        addFieldIfAvailable(selectedFields, fieldNames, 'Subdomain');
        addFieldIfAvailable(selectedFields, fieldNames, 'UrlPathPrefix');
        addFieldIfAvailable(selectedFields, fieldNames, 'SiteType');
        addFieldIfAvailable(selectedFields, fieldNames, 'GuestUserId');
        addFieldIfAvailable(selectedFields, fieldNames, 'CreatedDate');
        data.selectedSiteFields.addAll(selectedFields);

        List<SiteRecord> records = new List<SiteRecord>();

        for (
            Map<String, Object> row : exposureSourceProvider.queryRows(
                SITE_OBJECT,
                selectedFields
            )
        ) {
            SiteRecord record = new SiteRecord();
            record.siteId = sanitiseText(readString(row, 'Id'));
            record.name = sanitiseText(readString(row, 'Name'));
            record.masterLabel = sanitiseText(readString(row, 'MasterLabel'));
            record.status = sanitiseText(readString(row, 'Status'));
            record.isActive = readBoolean(row, 'IsActive');
            record.subdomain = readString(row, 'Subdomain');
            record.urlPathPrefix = readString(row, 'UrlPathPrefix');
            record.siteType = sanitiseText(readString(row, 'SiteType'));
            record.guestUserId = sanitiseText(readString(row, 'GuestUserId'));
            record.createdDate = sanitiseText(readString(row, 'CreatedDate'));
            records.add(record);
        }

        return records;
    }

    private static List<NetworkRecord> queryNetworks(
        ExposureData data,
        Set<String> fieldNames
    ) {
        List<String> selectedFields = new List<String>{ 'Id' };
        addFieldIfAvailable(selectedFields, fieldNames, 'Name');
        addFieldIfAvailable(selectedFields, fieldNames, 'Status');
        addFieldIfAvailable(selectedFields, fieldNames, 'UrlPathPrefix');
        addFieldIfAvailable(selectedFields, fieldNames, 'CreatedDate');
        data.selectedNetworkFields.addAll(selectedFields);

        List<NetworkRecord> records = new List<NetworkRecord>();

        for (
            Map<String, Object> row : exposureSourceProvider.queryRows(
                NETWORK_OBJECT,
                selectedFields
            )
        ) {
            NetworkRecord record = new NetworkRecord();
            record.networkId = sanitiseText(readString(row, 'Id'));
            record.name = sanitiseText(readString(row, 'Name'));
            record.status = sanitiseText(readString(row, 'Status'));
            record.urlPathPrefix = readString(row, 'UrlPathPrefix');
            record.createdDate = sanitiseText(readString(row, 'CreatedDate'));
            records.add(record);
        }

        return records;
    }

    private static void enrichGuestProfileSummaries(
        ExposureData data,
        Id securityScanId,
        String correlationId
    ) {
        Set<Id> guestUserIds = new Set<Id>();
        List<SiteRecord> safeSites = data == null ||
            data.sites == null
            ? new List<SiteRecord>()
            : data.sites;

        for (SiteRecord site : safeSites) {
            if (isSalesforceId(site.guestUserId)) {
                guestUserIds.add((Id) site.guestUserId);
            }
        }

        if (guestUserIds.isEmpty()) {
            data.guestEnrichmentSucceeded = true;
            return;
        }

        data.guestEnrichmentAttempted = true;
        Map<Id, String> profileByUserId;

        try {
            profileByUserId = exposureSourceProvider.queryGuestProfileNames(
                guestUserIds
            );
        } catch (Exception ex) {
            data.guestEnrichmentSucceeded = false;
            data.guestCoverageReasonCode = SOURCE_VISIBILITY_LIMITED_REASON;
            logSourceFailure(
                securityScanId,
                correlationId,
                'Guest-profile enrichment failed.',
                ex
            );
            return;
        }

        if (profileByUserId == null) {
            data.guestEnrichmentSucceeded = false;
            data.guestCoverageReasonCode = COVERAGE_LIMITED_REASON;
            return;
        }

        for (SiteRecord site : safeSites) {
            if (
                isSalesforceId(site.guestUserId) &&
                profileByUserId.containsKey((Id) site.guestUserId)
            ) {
                site.guestProfileName = sanitiseText(
                    profileByUserId.get((Id) site.guestUserId)
                );
            }
        }

        data.guestEnrichmentSucceeded = true;
    }

    private static Boolean hasSafeIdField(Set<String> fieldNames) {
        return containsFieldIgnoreCase(fieldNames, 'Id');
    }

    @TestVisible
    private static Boolean containsFieldIgnoreCase(
        Set<String> fieldNames,
        String expectedFieldName
    ) {
        if (fieldNames == null || String.isBlank(expectedFieldName)) {
            return false;
        }

        for (String fieldName : fieldNames) {
            if (
                !String.isBlank(fieldName) &&
                fieldName.equalsIgnoreCase(expectedFieldName)
            ) {
                return true;
            }
        }

        return false;
    }

    private static void logSourceFailure(
        Id securityScanId,
        String correlationId,
        String safeMessage,
        Exception ex
    ) {
        SecurityObservatoryLogger.error(
            'SiteExposureScanner',
            securityScanId,
            correlationId,
            ex
        );
        SecurityObservatoryLogger.warning(
            'SiteExposureScanner',
            securityScanId,
            correlationId,
            safeMessage
        );
    }

    private static void addFieldIfAvailable(
        List<String> selectedFields,
        Set<String> fieldNames,
        String fieldName
    ) {
        if (containsFieldIgnoreCase(fieldNames, fieldName)) {
            selectedFields.add(fieldName);
        }
    }

    private static ExposureSummary buildSummary(ExposureData data) {
        ExposureSummary summary = new ExposureSummary();

        for (SiteRecord site : getSites(data)) {
            summary.siteTotalCount++;

            if (isActiveSite(site)) {
                summary.siteActiveCount++;
                summary.sitePublicExposureCount++;
            } else {
                summary.siteInactiveCount++;
            }
        }

        for (NetworkRecord network : getNetworks(data)) {
            summary.networkCount++;

            if (isActiveNetwork(network)) {
                summary.activeNetworkCount++;
            }
        }

        return summary;
    }

    private static Integer insertMetrics(
        Id securityScanId,
        Date scanDate,
        ExposureSummary summary,
        ExposureData data
    ) {
        Boolean siteAvailable =
            data != null &&
            data.siteAcquisitionSucceeded == true;
        Boolean networkAvailable =
            data != null &&
            data.networkAcquisitionSucceeded == true;
        List<Security_Metric__c> metrics = new List<Security_Metric__c>{
            buildMetric(
                securityScanId,
                scanDate,
                SITE_SECTION,
                SITE_TOTAL_METRIC_KEY,
                'Sites',
                siteAvailable ? summary.siteTotalCount : null,
                siteAvailable
                    ? (summary.siteTotalCount > 0 ? 'Info' : 'None')
                    : 'Medium',
                220,
                buildMetricEvidence(data, true),
                buildMetricRecommendation(data, true)
            ),
            buildMetric(
                securityScanId,
                scanDate,
                SITE_SECTION,
                SITE_ACTIVE_METRIC_KEY,
                'Active Sites',
                siteAvailable ? summary.siteActiveCount : null,
                siteAvailable
                    ? (summary.siteActiveCount > 0 ? 'Medium' : 'None')
                    : 'Medium',
                221,
                buildMetricEvidence(data, true),
                buildMetricRecommendation(data, true)
            ),
            buildMetric(
                securityScanId,
                scanDate,
                SITE_SECTION,
                SITE_INACTIVE_METRIC_KEY,
                'Inactive Sites',
                siteAvailable ? summary.siteInactiveCount : null,
                siteAvailable ? 'None' : 'Medium',
                222,
                buildMetricEvidence(data, true),
                buildMetricRecommendation(data, true)
            ),
            buildMetric(
                securityScanId,
                scanDate,
                SITE_SECTION,
                SITE_PUBLIC_EXPOSURE_METRIC_KEY,
                'Public Site Exposure',
                siteAvailable ? summary.sitePublicExposureCount : null,
                siteAvailable
                    ? (summary.sitePublicExposureCount > 0 ? 'Medium' : 'None')
                    : 'Medium',
                223,
                buildMetricEvidence(data, true),
                buildMetricRecommendation(data, true)
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXPERIENCE_CLOUD_SECTION,
                NETWORK_TOTAL_METRIC_KEY,
                'Experience Cloud Networks',
                networkAvailable ? summary.networkCount : null,
                networkAvailable
                    ? (summary.networkCount > 0 ? 'Info' : 'None')
                    : 'Medium',
                224,
                buildMetricEvidence(data, false),
                buildMetricRecommendation(data, false)
            ),
            buildMetric(
                securityScanId,
                scanDate,
                EXPERIENCE_CLOUD_SECTION,
                NETWORK_ACTIVE_METRIC_KEY,
                'Active Experience Cloud Networks',
                networkAvailable ? summary.activeNetworkCount : null,
                networkAvailable
                    ? (summary.activeNetworkCount > 0 ? 'Medium' : 'None')
                    : 'Medium',
                225,
                buildMetricEvidence(data, false),
                buildMetricRecommendation(data, false)
            )
        };

        Database.insert(metrics, AccessLevel.USER_MODE);
        return metrics.size();
    }

    private static Security_Metric__c buildMetric(
        Id securityScanId,
        Date scanDate,
        String section,
        String metricKey,
        String metricLabel,
        Integer value,
        String severity,
        Integer displayOrder,
        String evidence,
        String recommendation
    ) {
        Security_Metric__c metric = new Security_Metric__c();
        metric.SecurityScan__c = securityScanId;
        metric.ScanDate__c = scanDate;
        metric.Section__c = section;
        metric.MetricKey__c = metricKey;
        metric.MetricLabel__c = metricLabel;
        metric.MetricType__c = 'Count';
        metric.NumberValue__c = value;
        metric.Severity__c = severity;
        metric.DisplayOrder__c = displayOrder;
        metric.Evidence__c = evidence;
        metric.Recommendation__c = recommendation;
        return metric;
    }

    private static DetailInsertResult insertDetailRows(
        Security_Scan__c scanRecord,
        Date scanDate,
        ExposureData data
    ) {
        DetailInsertResult result = new DetailInsertResult();
        List<Security_Scan_Detail__c> details = buildCoverageDetails(
            scanRecord,
            data
        );
        Id securityScanId = scanRecord.Id;

        for (SiteRecord site : getSites(data)) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            SiteDerivedValues values = buildSiteDerivedValues(site);
            result.siteValuesByRecord.put(site, values);
            addSiteDetail(
                details,
                securityScanId,
                scanDate,
                values,
                SITE_TOTAL_METRIC_KEY,
                'Site Inventory'
            );

            if (values.isActive) {
                addSiteDetail(
                    details,
                    securityScanId,
                    scanDate,
                    values,
                    SITE_ACTIVE_METRIC_KEY,
                    'Active Site'
                );
                addSiteDetail(
                    details,
                    securityScanId,
                    scanDate,
                    values,
                    SITE_PUBLIC_EXPOSURE_METRIC_KEY,
                    'Public Site Exposure'
                );
            } else {
                addSiteDetail(
                    details,
                    securityScanId,
                    scanDate,
                    values,
                    SITE_INACTIVE_METRIC_KEY,
                    'Inactive Site'
                );
            }
        }

        for (NetworkRecord network : getNetworks(data)) {
            if (details.size() >= MAX_DETAIL_ROWS) {
                break;
            }

            NetworkDerivedValues values = buildNetworkDerivedValues(network);
            result.networkValuesByRecord.put(network, values);
            addNetworkDetail(
                details,
                securityScanId,
                scanDate,
                values,
                NETWORK_TOTAL_METRIC_KEY,
                'Experience Cloud Network'
            );

            if (values.isActive) {
                addNetworkDetail(
                    details,
                    securityScanId,
                    scanDate,
                    values,
                    NETWORK_ACTIVE_METRIC_KEY,
                    'Active Experience Cloud Network'
                );
            }
        }

        details = retainDetailsWithCoverageReservation(details);
        if (!details.isEmpty()) {
            Database.insert(details, AccessLevel.USER_MODE);
        }

        result.rowsInserted = details.size();
        return result;
    }

    private static List<Security_Scan_Detail__c> retainDetailsWithCoverageReservation(
        List<Security_Scan_Detail__c> details
    ) {
        if (!SecurityObservatoryExposurePolicy.isTopIssues()) {
            return SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                details
            );
        }

        Integer retainedRowLimit = SecurityObservatoryExposurePolicy.getRetainedRowLimit(
            MAX_DETAIL_ROWS
        );
        List<Security_Scan_Detail__c> coverageDetails = new List<Security_Scan_Detail__c>();
        List<Security_Scan_Detail__c> evidenceDetails = new List<Security_Scan_Detail__c>();

        for (
            Security_Scan_Detail__c detail : details == null
                ? new List<Security_Scan_Detail__c>()
                : details
        ) {
            if (isSourceCoverageDetail(detail)) {
                coverageDetails.add(detail);
            } else {
                evidenceDetails.add(detail);
            }
        }

        List<Security_Scan_Detail__c> retainedDetails = SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
            coverageDetails,
            retainedRowLimit
        );
        Integer remainingRowLimit = Math.max(
            0,
            retainedRowLimit - retainedDetails.size()
        );
        retainedDetails.addAll(
            SecurityObservatoryExposurePolicy.retainHighestPriorityDetails(
                evidenceDetails,
                remainingRowLimit
            )
        );
        return retainedDetails;
    }

    private static Boolean isSourceCoverageDetail(
        Security_Scan_Detail__c detail
    ) {
        return detail != null &&
            (detail.MetricKey__c == SITE_SOURCE_COVERAGE_GAP_METRIC_KEY ||
            detail.MetricKey__c == NETWORK_SOURCE_COVERAGE_GAP_METRIC_KEY);
    }

    @TestVisible
    private static List<Security_Scan_Detail__c> buildCoverageDetails(
        Security_Scan__c scanRecord,
        ExposureData data
    ) {
        List<Security_Scan_Detail__c> details = new List<Security_Scan_Detail__c>();
        if (scanRecord == null || data == null) {
            return details;
        }

        if (data.siteAcquisitionSucceeded != true) {
            details.add(
                buildCoverageDetail(
                    scanRecord,
                    SITE_SECTION,
                    SITE_SOURCE_COVERAGE_GAP_METRIC_KEY,
                    SITE_OBJECT,
                    'Salesforce Site source',
                    normaliseCoverageReasonCode(
                        data.siteCoverageReasonCode,
                        SOURCE_QUERY_UNAVAILABLE_REASON
                    ),
                    SITE_SOURCE_UNAVAILABLE_EVIDENCE,
                    SITE_SOURCE_UNAVAILABLE_RECOMMENDATION
                )
            );
        } else if (data.guestEnrichmentSucceeded != true) {
            details.add(
                buildCoverageDetail(
                    scanRecord,
                    SITE_SECTION,
                    SITE_SOURCE_COVERAGE_GAP_METRIC_KEY,
                    'User',
                    'Site guest-profile enrichment source',
                    normaliseCoverageReasonCode(
                        data.guestCoverageReasonCode,
                        COVERAGE_LIMITED_REASON
                    ),
                    GUEST_ENRICHMENT_LIMITED_EVIDENCE,
                    GUEST_ENRICHMENT_LIMITED_RECOMMENDATION
                )
            );
        }

        if (data.networkAcquisitionSucceeded != true) {
            Boolean sourceNotExposed =
                data.networkCoverageReasonCode == SOURCE_NOT_EXPOSED_REASON;
            details.add(
                buildCoverageDetail(
                    scanRecord,
                    EXPERIENCE_CLOUD_SECTION,
                    NETWORK_SOURCE_COVERAGE_GAP_METRIC_KEY,
                    NETWORK_OBJECT,
                    'Experience Cloud Network source',
                    normaliseCoverageReasonCode(
                        data.networkCoverageReasonCode,
                        SOURCE_QUERY_UNAVAILABLE_REASON
                    ),
                    sourceNotExposed
                        ? NETWORK_SOURCE_NOT_EXPOSED_EVIDENCE
                        : NETWORK_SOURCE_UNAVAILABLE_EVIDENCE,
                    sourceNotExposed
                        ? NETWORK_SOURCE_NOT_EXPOSED_RECOMMENDATION
                        : NETWORK_SOURCE_UNAVAILABLE_RECOMMENDATION
                )
            );
        }

        return details;
    }

    private static Security_Scan_Detail__c buildCoverageDetail(
        Security_Scan__c scanRecord,
        String section,
        String metricKey,
        String sourceObjectApiName,
        String sourceRecordName,
        String reasonCode,
        String evidence,
        String recommendation
    ) {
        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(
            detail,
            SecurityEvidenceType.INFERRED
        );
        detail.SecurityScan__c = scanRecord.Id;
        detail.DetailKey__c = metricKey + ':' + String.valueOf(scanRecord.Id);
        detail.Section__c = section;
        detail.MetricKey__c = metricKey;
        detail.DetailType__c = 'Source Coverage Check';
        detail.SubjectName__c = sourceRecordName;
        detail.SourceObjectApiName__c = sourceObjectApiName;
        detail.SourceRecordName__c = sourceRecordName;
        Boolean sourceNotExposed = reasonCode == SOURCE_NOT_EXPOSED_REASON;
        detail.Status__c = sourceNotExposed ? 'unsupported' : 'unavailable';
        detail.ApiType__c = reasonCode;
        detail.Count__c = 1;
        detail.RiskLevel__c = sourceNotExposed ? 'Info' : 'Medium';
        detail.Evidence__c = evidence;
        detail.Recommendation__c = recommendation;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = scanRecord.RetainUntil__c != null
            ? scanRecord.RetainUntil__c
            : Date.today().addDays(365);
        detail.Source_Org__c = scanRecord.Source_Org__c;
        return detail;
    }

    private static void addSiteDetail(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        Date scanDate,
        SiteDerivedValues values,
        String metricKey,
        String detailType
    ) {
        if (details.size() >= MAX_DETAIL_ROWS) {
            return;
        }

        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildSiteDetailKey(
            securityScanId,
            metricKey,
            detailType,
            values.sourceFingerprint
        );
        detail.Section__c = SITE_SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = values.findingKey;
        detail.DetailType__c = detailType;
        detail.SourceObjectApiName__c = SITE_OBJECT;
        detail.SourceRecordId__c = values.site == null
            ? null
            : values.site.siteId;
        detail.SourceRecordName__c = values.sourceName;
        detail.Status__c = values.status.left(255);
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Platform__c = values.locationSummary.left(255);
        detail.Application__c = values.guestSummary.left(255);
        detail.ApiType__c = values.category.left(80);
        detail.RiskLevel__c = values.riskLevel;
        detail.Evidence__c = values.evidence;
        detail.Recommendation__c = values.recommendation;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        details.add(detail);
    }

    private static void addNetworkDetail(
        List<Security_Scan_Detail__c> details,
        Id securityScanId,
        Date scanDate,
        NetworkDerivedValues values,
        String metricKey,
        String detailType
    ) {
        if (details.size() >= MAX_DETAIL_ROWS) {
            return;
        }

        Security_Scan_Detail__c detail = new Security_Scan_Detail__c();
        SecurityEvidenceType.setDetailType(detail, null);
        detail.SecurityScan__c = securityScanId;
        detail.DetailKey__c = buildNetworkDetailKey(
            securityScanId,
            metricKey,
            detailType,
            values.sourceFingerprint
        );
        detail.Section__c = EXPERIENCE_CLOUD_SECTION;
        detail.MetricKey__c = metricKey;
        detail.FindingKey__c = values.findingKey;
        detail.DetailType__c = detailType;
        detail.SourceObjectApiName__c = NETWORK_OBJECT;
        detail.SourceRecordId__c = values.network == null
            ? null
            : values.network.networkId;
        detail.SourceRecordName__c = values.sourceName;
        detail.Status__c = values.status.left(255);
        detail.LastObservedAt__c = System.now();
        detail.Count__c = 1;
        detail.Platform__c = values.locationSummary.left(255);
        detail.Application__c = ('Created=' +
            firstNonBlank(
                values.network == null ? null : values.network.createdDate,
                null,
                null,
                'Not captured'
            ))
            .left(255);
        detail.ApiType__c = 'Experience Cloud Network';
        detail.RiskLevel__c = values.riskLevel;
        detail.Evidence__c = values.evidence;
        detail.Recommendation__c = values.recommendation;
        detail.SensitiveDataRedacted__c = true;
        detail.RetainUntil__c = Date.today().addDays(365);
        details.add(detail);
    }

    private static Integer insertFindings(
        Id securityScanId,
        Date scanDate,
        ExposureData data,
        DetailInsertResult detailResult
    ) {
        List<Security_Finding__c> findings = new List<Security_Finding__c>();

        for (SiteRecord site : getSites(data)) {
            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            SiteDerivedValues values = detailResult.siteValuesByRecord.get(
                site
            );
            if (values == null) {
                if (!isActiveSite(site)) {
                    continue;
                }

                values = buildSiteDerivedValues(site);
                detailResult.siteValuesByRecord.put(site, values);
            } else if (!values.isActive) {
                continue;
            }

            findings.add(buildSiteFinding(securityScanId, scanDate, values));
        }

        for (NetworkRecord network : getNetworks(data)) {
            if (findings.size() >= MAX_FINDINGS) {
                break;
            }

            NetworkDerivedValues values = detailResult.networkValuesByRecord.get(
                network
            );
            if (values == null) {
                if (!isActiveNetwork(network)) {
                    continue;
                }

                values = buildNetworkDerivedValues(network);
                detailResult.networkValuesByRecord.put(network, values);
            } else if (!values.isActive) {
                continue;
            }

            findings.add(buildNetworkFinding(securityScanId, scanDate, values));
        }

        findings = SecurityObservatoryExposurePolicy.retainHighestPriorityFindings(
            findings
        );
        if (!findings.isEmpty()) {
            Database.insert(findings, AccessLevel.USER_MODE);
        }

        return findings.size();
    }

    private static Security_Finding__c buildSiteFinding(
        Id securityScanId,
        Date scanDate,
        SiteDerivedValues values
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = values.findingKey;
        finding.FindingFingerprint__c = values.findingFingerprint;
        finding.Title__c = ((values.hasGuestExposure
                ? 'Active public Site with guest profile exposure indicator'
                : 'Active public Site') +
            ': ' +
            values.sourceName)
            .left(255);
        finding.Category__c = 'Site';
        finding.Severity__c = values.hasGuestExposure ? 'High' : 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = values.hasGuestExposure ? 80 : 50;
        finding.Evidence__c = values.evidence;
        finding.Recommendation__c = values.recommendation;
        finding.SourceObjectApiName__c = SITE_OBJECT;
        finding.SourceRecordId__c = values.site == null
            ? null
            : values.site.siteId;
        finding.SourceRecordName__c = values.sourceName;
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.OBSERVED
        );
        return finding;
    }

    private static Security_Finding__c buildNetworkFinding(
        Id securityScanId,
        Date scanDate,
        NetworkDerivedValues values
    ) {
        Security_Finding__c finding = new Security_Finding__c();
        SecurityEvidenceType.setFindingType(finding, null);
        finding.SecurityScan__c = securityScanId;
        finding.ScanDate__c = scanDate;
        finding.FindingKey__c = values.findingKey;
        finding.FindingFingerprint__c = values.findingFingerprint;
        finding.Title__c = ('Active Experience Cloud network: ' +
            values.sourceName)
            .left(255);
        finding.Category__c = 'Experience Cloud';
        finding.Severity__c = 'Medium';
        finding.Status__c = 'New';
        finding.DeltaStatus__c = 'New';
        finding.RiskScore__c = 50;
        finding.Evidence__c = values.evidence;
        finding.Recommendation__c = values.recommendation;
        finding.SourceObjectApiName__c = NETWORK_OBJECT;
        finding.SourceRecordId__c = values.network == null
            ? null
            : values.network.networkId;
        finding.SourceRecordName__c = values.sourceName;
        finding.ExternalSystem__c = 'Salesforce';
        finding.ObservedAt__c = System.now();
        finding.FirstSeenAt__c = System.now();
        finding.LastSeenAt__c = System.now();
        finding.SensitiveDataRedacted__c = true;
        finding.SecurityRelevant__c = true;
        finding.RetainUntil__c = Date.today().addDays(365);
        SecurityEvidenceType.setFindingType(
            finding,
            SecurityEvidenceType.OBSERVED
        );
        return finding;
    }

    private static Boolean isActiveSite(SiteRecord site) {
        if (site == null) {
            return false;
        }

        if (site.isActive != null) {
            return site.isActive;
        }

        String status = normalise(site.status);
        if (
            status.contains('inactive') ||
            status == 'closed' ||
            status == 'disabled'
        ) {
            return false;
        }

        return status == 'active' ||
            status == 'live' ||
            status == 'published' ||
            status.contains('active');
    }

    private static Boolean isActiveNetwork(NetworkRecord network) {
        String status = normalise(network == null ? null : network.status);
        if (
            status.contains('inactive') ||
            status == 'closed' ||
            status == 'disabled'
        ) {
            return false;
        }

        return status == 'active' ||
            status == 'live' ||
            status == 'published' ||
            status.contains('active');
    }

    private static Boolean hasGuestExposureIndicator(SiteRecord site) {
        return site != null &&
            (!String.isBlank(site.guestUserId) ||
            !String.isBlank(site.guestProfileName));
    }

    private static SiteDerivedValues buildSiteDerivedValues(SiteRecord site) {
        SiteDerivedValues values = new SiteDerivedValues();
        values.site = site;
        values.isActive = isActiveSite(site);
        values.hasGuestExposure = hasGuestExposureIndicator(site);
        values.ruleKey = values.hasGuestExposure
            ? GUEST_PROFILE_SITE_RULE_KEY
            : ACTIVE_PUBLIC_SITE_RULE_KEY;
        values.sourceName = getSiteName(site);
        values.status = values.isActive
            ? (values.hasGuestExposure
                  ? 'Active public Site with guest profile exposure indicator'
                  : 'Active public Site')
            : 'Inactive or closed Site';
        values.locationSummary = buildSiteLocationSummary(site);
        values.guestSummary = buildGuestSummary(site, values.hasGuestExposure);
        values.category = getSiteCategory(site);
        values.riskLevel = values.isActive
            ? (values.hasGuestExposure ? 'High' : 'Medium')
            : 'Info';
        values.recommendation = values.isActive
            ? (values.hasGuestExposure
                  ? 'Review the active Site and guest profile permissions manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.'
                  : 'Review the active public Site manually in Salesforce Setup and confirm the exposure is intended. This recommendation is advisory; the Observatory does not change org configuration.')
            : 'Review inactive or closed Site metadata manually as part of periodic exposure governance. This recommendation is advisory; the Observatory does not change org configuration.';
        values.sourceFingerprint = buildSiteFingerprint(
            site,
            values.sourceName,
            values.locationSummary,
            values.status
        );

        if (values.isActive) {
            values.findingFingerprint = buildFindingFingerprint(
                values.ruleKey,
                values.sourceFingerprint
            );
            values.findingKey =
                values.ruleKey +
                ':' +
                values.findingFingerprint.left(24);
        }

        values.evidence = buildSiteEvidence(values);
        return values;
    }

    private static NetworkDerivedValues buildNetworkDerivedValues(
        NetworkRecord network
    ) {
        NetworkDerivedValues values = new NetworkDerivedValues();
        values.network = network;
        values.isActive = isActiveNetwork(network);
        values.sourceName = getNetworkName(network);
        values.status = values.isActive
            ? 'Active Experience Cloud network'
            : 'Inactive Experience Cloud network';
        values.locationSummary = buildNetworkLocationSummary(network);
        values.riskLevel = values.isActive ? 'Medium' : 'Info';
        values.recommendation = values.isActive
            ? 'Review active Experience Cloud network exposure, audience and access settings manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.'
            : 'Review Experience Cloud network metadata manually as part of periodic exposure governance. This recommendation is advisory; the Observatory does not change org configuration.';
        values.sourceFingerprint = buildNetworkFingerprint(
            network,
            values.sourceName,
            values.locationSummary,
            values.status
        );
        if (values.isActive) {
            values.findingFingerprint = buildFindingFingerprint(
                ACTIVE_NETWORK_RULE_KEY,
                values.sourceFingerprint
            );
            values.findingKey =
                ACTIVE_NETWORK_RULE_KEY +
                ':' +
                values.findingFingerprint.left(24);
        }
        values.evidence = buildNetworkEvidence(values);
        return values;
    }

    private static String buildSiteEvidence(SiteDerivedValues values) {
        SiteRecord site = values.site;
        return sanitiseText(
                'Site=' +
                    values.sourceName +
                    '; Status=' +
                    firstNonBlank(
                        site == null ? null : site.status,
                        null,
                        null,
                        values.status
                    ) +
                    '; Active=' +
                    formatBoolean(values.isActive) +
                    '; Category=' +
                    values.category +
                    '; Location=' +
                    values.locationSummary +
                    '; Guest Summary=' +
                    values.guestSummary +
                    '; Risk=' +
                    values.status +
                    '. Guest usernames, guest user IDs, query strings, fragments, tokens, session identifiers, secrets and raw sensitive URLs are not stored.'
            )
            .left(30000);
    }

    private static String buildNetworkEvidence(NetworkDerivedValues values) {
        NetworkRecord network = values.network;
        return sanitiseText(
                'Network=' +
                    values.sourceName +
                    '; Status=' +
                    firstNonBlank(
                        network == null ? null : network.status,
                        null,
                        null,
                        values.status
                    ) +
                    '; Location=' +
                    values.locationSummary +
                    '; Risk=' +
                    values.status +
                    '. Query strings, fragments, tokens, session identifiers, secrets and raw sensitive URLs are not stored.'
            )
            .left(30000);
    }

    private static String buildMetricEvidence(
        ExposureData data,
        Boolean siteMetric
    ) {
        if (siteMetric == true) {
            if (data == null || data.siteAcquisitionSucceeded != true) {
                return SITE_SOURCE_UNAVAILABLE_EVIDENCE;
            }
            return data.guestEnrichmentSucceeded == true
                ? SITE_SOURCE_AVAILABLE_EVIDENCE
                : GUEST_ENRICHMENT_LIMITED_EVIDENCE;
        }

        if (data != null && data.networkAcquisitionSucceeded == true) {
            return data.networkAcquiredFromNativeCommunities == true
                ? NETWORK_NATIVE_SOURCE_AVAILABLE_EVIDENCE
                : NETWORK_SOURCE_AVAILABLE_EVIDENCE;
        }
        return data != null &&
            data.networkCoverageReasonCode == SOURCE_NOT_EXPOSED_REASON
            ? NETWORK_SOURCE_NOT_EXPOSED_EVIDENCE
            : NETWORK_SOURCE_UNAVAILABLE_EVIDENCE;
    }

    private static String buildMetricRecommendation(
        ExposureData data,
        Boolean siteMetric
    ) {
        if (siteMetric == true) {
            if (data == null || data.siteAcquisitionSucceeded != true) {
                return SITE_SOURCE_UNAVAILABLE_RECOMMENDATION;
            }
            if (data.guestEnrichmentSucceeded != true) {
                return GUEST_ENRICHMENT_LIMITED_RECOMMENDATION;
            }
            return 'Review Salesforce Site exposure manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
        }

        if (data != null && data.networkAcquisitionSucceeded == true) {
            return 'Review Experience Cloud exposure manually in Salesforce Setup. This recommendation is advisory; the Observatory does not change org configuration.';
        }
        return data != null &&
            data.networkCoverageReasonCode == SOURCE_NOT_EXPOSED_REASON
            ? NETWORK_SOURCE_NOT_EXPOSED_RECOMMENDATION
            : NETWORK_SOURCE_UNAVAILABLE_RECOMMENDATION;
    }

    private static String getSiteName(SiteRecord site) {
        return sanitiseText(
                firstNonBlank(
                    site == null ? null : site.masterLabel,
                    site == null ? null : site.name,
                    site == null ? null : site.siteId,
                    'Unknown Site'
                )
            )
            .left(255);
    }

    private static String getNetworkName(NetworkRecord network) {
        return sanitiseText(
                firstNonBlank(
                    network == null ? null : network.name,
                    network == null ? null : network.networkId,
                    null,
                    'Unknown Experience Cloud Network'
                )
            )
            .left(255);
    }

    private static String getSiteCategory(SiteRecord site) {
        return sanitiseText(
            firstNonBlank(
                site == null ? null : site.siteType,
                null,
                null,
                'Salesforce Site'
            )
        );
    }

    private static String buildGuestSummary(
        SiteRecord site,
        Boolean hasGuestExposure
    ) {
        if (!hasGuestExposure) {
            return 'Guest profile not captured';
        }

        return sanitiseText(
            'Guest User=Present; Guest Profile=' +
            firstNonBlank(
                site == null ? null : site.guestProfileName,
                null,
                null,
                'Profile not captured'
            )
        );
    }

    private static String buildSiteLocationSummary(SiteRecord site) {
        return 'Domain=' +
            safeLocationPart(site == null ? null : site.subdomain) +
            '; Path=' +
            safePath(site == null ? null : site.urlPathPrefix);
    }

    private static String buildNetworkLocationSummary(NetworkRecord network) {
        return 'Path=' +
            safePath(network == null ? null : network.urlPathPrefix);
    }

    private static String safeLocationPart(String value) {
        if (String.isBlank(value)) {
            return 'Not captured';
        }

        String candidate = stripQueryAndFragment(value.trim());
        Integer schemeIndex = candidate.indexOf('://');

        if (schemeIndex > 0) {
            String remainder = candidate.substring(schemeIndex + 3);
            Integer pathIndex = remainder.indexOf('/');
            candidate = pathIndex >= 0
                ? remainder.substring(0, pathIndex)
                : remainder;
        }

        Integer credentialIndex = candidate.lastIndexOf('@');

        if (credentialIndex >= 0) {
            candidate = candidate.substring(credentialIndex + 1);
        }

        return sanitiseText(candidate).left(180);
    }

    private static String safePath(String value) {
        if (String.isBlank(value)) {
            return 'Not captured';
        }

        String candidate = stripQueryAndFragment(value.trim());

        if (String.isBlank(candidate)) {
            return 'Not captured';
        }

        if (candidate.contains('://')) {
            Integer schemeIndex = candidate.indexOf('://');
            String remainder = candidate.substring(schemeIndex + 3);
            Integer pathIndex = remainder.indexOf('/');
            candidate = pathIndex >= 0 ? remainder.substring(pathIndex) : '';
        }

        if (String.isBlank(candidate) || candidate == '/') {
            return '/';
        }

        List<String> safeSegments = new List<String>();

        for (String segment : candidate.split('/')) {
            if (String.isBlank(segment)) {
                continue;
            }

            safeSegments.add(
                isSensitiveSegment(segment)
                    ? '[redacted]'
                    : sanitiseText(segment.left(80))
            );
        }

        return safeSegments.isEmpty()
            ? '/'
            : '/' + String.join(safeSegments, '/');
    }

    private static String stripQueryAndFragment(String value) {
        String candidate = String.isBlank(value) ? '' : value;
        Integer fragmentIndex = candidate.indexOf('#');

        if (fragmentIndex >= 0) {
            candidate = candidate.substring(0, fragmentIndex);
        }

        Integer queryIndex = candidate.indexOf('?');

        if (queryIndex >= 0) {
            candidate = candidate.substring(0, queryIndex);
        }

        return candidate;
    }

    private static Boolean isSensitiveSegment(String segment) {
        String normalised = normalise(segment);
        return normalised.contains('token') ||
            normalised.contains('secret') ||
            normalised.contains('session') ||
            normalised.contains('password') ||
            normalised.contains('passwd') ||
            normalised.contains('apikey') ||
            normalised.contains('api_key') ||
            normalised.contains('clientsecret') ||
            normalised.contains('client_secret');
    }

    private static String buildFindingFingerprint(
        String ruleKey,
        String sourceFingerprint
    ) {
        String source = ruleKey + '|' + sourceFingerprint;
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildSiteFingerprint(
        SiteRecord site,
        String sourceName,
        String locationSummary,
        String status
    ) {
        String source =
            sourceName +
            '|' +
            String.valueOf(site == null ? null : site.siteId) +
            '|' +
            locationSummary +
            '|' +
            status;
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildNetworkFingerprint(
        NetworkRecord network,
        String sourceName,
        String locationSummary,
        String status
    ) {
        String source =
            sourceName +
            '|' +
            String.valueOf(network == null ? null : network.networkId) +
            '|' +
            locationSummary +
            '|' +
            status;
        return EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
    }

    private static String buildSiteDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        String sourceFingerprint
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            detailType +
            '|' +
            sourceFingerprint;
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static String buildNetworkDetailKey(
        Id securityScanId,
        String metricKey,
        String detailType,
        String sourceFingerprint
    ) {
        String source =
            String.valueOf(securityScanId) +
            '|' +
            metricKey +
            '|' +
            detailType +
            '|' +
            sourceFingerprint;
        String digest = EncodingUtil.convertToHex(
            Crypto.generateDigest('SHA-256', Blob.valueOf(source))
        );
        return String.valueOf(securityScanId) +
            ':' +
            metricKey +
            ':' +
            digest.left(24);
    }

    private static List<SiteRecord> getSites(ExposureData data) {
        return data == null ||
            data.siteAcquisitionSucceeded != true ||
            data.sites == null
            ? new List<SiteRecord>()
            : data.sites;
    }

    private static List<NetworkRecord> getNetworks(ExposureData data) {
        return data == null ||
            data.networkAcquisitionSucceeded != true ||
            data.networks == null
            ? new List<NetworkRecord>()
            : data.networks;
    }

    private static String readString(
        Map<String, Object> row,
        String fieldName
    ) {
        if (row == null || String.isBlank(fieldName)) {
            return null;
        }

        Object value = row.get(fieldName);
        return value == null ? null : String.valueOf(value);
    }

    private static Boolean readBoolean(
        Map<String, Object> row,
        String fieldName
    ) {
        Object value = row == null ? null : row.get(fieldName);

        if (value == null) {
            return null;
        }

        if (value instanceof Boolean) {
            return (Boolean) value;
        }

        String textValue = String.valueOf(value).trim().toLowerCase();

        if (textValue == 'true' || textValue == '1' || textValue == 'yes') {
            return true;
        }

        if (textValue == 'false' || textValue == '0' || textValue == 'no') {
            return false;
        }

        return null;
    }

    private static Boolean isSalesforceId(String value) {
        if (String.isBlank(value)) {
            return false;
        }

        try {
            Id parsedId = (Id) value;
            return parsedId != null;
        } catch (Exception ex) {
            return false;
        }
    }

    private static Boolean hasCoverageGap(ExposureData data) {
        return data == null ||
            data.siteAcquisitionSucceeded != true ||
            data.networkAcquisitionSucceeded != true ||
            data.guestEnrichmentSucceeded != true;
    }

    private static String normaliseCoverageReasonCode(
        String rawReasonCode,
        String fallbackReasonCode
    ) {
        String reasonCode = String.isBlank(rawReasonCode)
            ? null
            : rawReasonCode.trim().toLowerCase().replace(' ', '_');
        if (
            !String.isBlank(reasonCode) &&
            SAFE_COVERAGE_REASON_CODES.contains(reasonCode)
        ) {
            return reasonCode;
        }
        return SAFE_COVERAGE_REASON_CODES.contains(fallbackReasonCode)
            ? fallbackReasonCode
            : COVERAGE_LIMITED_REASON;
    }

    private static String sanitiseText(String value) {
        if (String.isBlank(value)) {
            return value;
        }

        String output = value.trim();
        output = output.replaceAll(
            '(?i)access[_-]?token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)refresh[_-]?token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)session[_-]?id\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)client[_-]?secret\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)password\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)secret\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED]'
        );
        output = output.replaceAll(
            '(?i)token\\s*[:=]\\s*[^\\s,;]+',
            '[REDACTED]'
        );
        output = output.replaceAll(
            '00D[A-Za-z0-9]{12,15}![A-Za-z0-9._-]+',
            '[REDACTED_SESSION_ID]'
        );
        return SecurityIpAddressSanitizer.redact(output).left(30000);
    }

    private static String firstNonBlank(
        String firstValue,
        String secondValue,
        String thirdValue,
        String fallbackValue
    ) {
        if (!String.isBlank(firstValue)) {
            return firstValue;
        }

        if (!String.isBlank(secondValue)) {
            return secondValue;
        }

        if (!String.isBlank(thirdValue)) {
            return thirdValue;
        }

        return fallbackValue;
    }

    private static String formatBoolean(Boolean value) {
        if (value == true) {
            return 'Yes';
        }

        if (value == false) {
            return 'No';
        }

        return 'Not captured';
    }

    private static String normalise(String value) {
        return String.isBlank(value) ? '' : value.trim().toLowerCase();
    }
}
