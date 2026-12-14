public inherited sharing class SecurityIpAddressSanitizer {
    private static final String REDACTED = '[redacted]';
    private static final Integer WINDOW_START_COUNT = 8192;
    // IPv6 discovery can capture at most 55 characters syntactically (eight
    // four-character hextets plus separators and a 15-character IPv4 tail);
    // 64 characters contain the complete candidate with nine chars of headroom.
    // Zones are handled against the full source after candidate validation.
    // IPv4 discovery captures at most 15 characters, so its 16-character
    // overlap contains every candidate beginning in the current start window.
    private static final Integer IPV6_WINDOW_OVERLAP = 64;
    private static final Integer IPV4_WINDOW_OVERLAP = 16;
    private static final String SANITISATION_FAILURE_MESSAGE = 'Response could not be sanitised safely.';
    private static final Pattern IPV6_CANDIDATE_PATTERN = Pattern.compile(
        '(?i)(?=((?:[0-9a-f]{0,4}:){2,8}(?:(?:[0-9]{1,3}\\.){3}[0-9]{1,3}|[0-9a-f]{1,4})?))'
    );
    private static final Pattern IPV4_CANDIDATE_PATTERN = Pattern.compile(
        '(?=((?:[0-9]{1,3}\\.){3}[0-9]{1,3}))'
    );
    private static final Pattern ZONE_PATTERN = Pattern.compile(
        '(?i)^%[a-z0-9_.-]+'
    );
    private static final Pattern VERSION_SERIES = Pattern.compile(
        '^(?:1\\.0\\.[01]|0\\.1\\.0)\\.\\d+$'
    );
    private static final Pattern VERSION_CONTEXT = Pattern.compile(
        '(?i)(?:\\bversion|\\bpackage|\\bprepackage|\\breleased?|\\bunlocked|\\bbeta|\\blineage|\\bbuild)[\\s:=v`*"_-]{1,12}$'
    );
    private static final Pattern VERSION_RANGE_AFTER = Pattern.compile(
        '^\\s*(?:->|→)\\s*(?:1\\.0\\.[01]|0\\.1\\.0)\\.\\d+`'
    );
    private static final Pattern VERSION_RANGE_BEFORE = Pattern.compile(
        '`(?:1\\.0\\.[01]|0\\.1\\.0)\\.\\d+\\s*(?:->|→)\\s*$'
    );
    private static final Pattern IP_CONTEXT = Pattern.compile(
        '(?i)sourceip|clientip|remoteaddr|ipaddress|raw.?ip|ipv[46]|\\bip\\s*[:=]'
    );
    private static final Pattern NUMERIC_HEXTET_SUFFIX = Pattern.compile(
        '(?i)^([0-9]+)[a-f]+$'
    );
    private static final Pattern HEXTET_PATTERN = Pattern.compile(
        '(?i)^[0-9a-f]{1,4}$'
    );
    private static final Pattern IPV6_HEXTET_CONTENT_PATTERN = Pattern.compile(
        '(?i)[0-9a-f]'
    );
    private static final Pattern IPV4_OCTET_PATTERN = Pattern.compile(
        '^(?:0|[1-9][0-9]{0,2})$'
    );

    private class DtoWalkFrame {
        private Map<String, Object> parentMap;
        private List<Object> parentList;
        private String mapKey;
        private Integer listIndex;
        private Object value;

        private DtoWalkFrame(
            Map<String, Object> parentMap,
            List<Object> parentList,
            String mapKey,
            Integer listIndex,
            Object value
        ) {
            this.parentMap = parentMap;
            this.parentList = parentList;
            this.mapKey = mapKey;
            this.listIndex = listIndex;
            this.value = value;
        }

        private void replaceValue(Object replacement) {
            if (parentMap != null) {
                parentMap.put(mapKey, replacement);
            } else if (parentList != null) {
                parentList.set(listIndex, replacement);
            }
        }
    }

    // BEGIN PRODUCT FIELD POLICY (verified against the classified package schema)
    private static final Map<String, Set<String>> PRODUCT_TEXT_FIELDS = new Map<String, Set<String>>{
        'Security_Asset_Required_Role__c' => new Set<String>{
            'EntitlementGroup__c',
            'EntitlementKey__c',
            'FunctionalRole__c',
            'Notes__c',
            'SourceOrgId__c',
            'SourceOrgName__c'
        },
        'Security_Asset_Snapshot__c' => new Set<String>{
            'AssetKey__c',
            'AssetName__c',
            'Evidence__c',
            'PreviousSnapshotId__c',
            'SnapshotHash__c',
            'SourceObjectApiName__c',
            'SourceRecordId__c'
        },
        'Security_Asset_Source__c' => new Set<String>{
            'AssetSourceKey__c',
            'Evidence__c',
            'LicenceName__c',
            'NamespacePrefix__c',
            'SnapshotHash__c',
            'SourceDeveloperName__c',
            'SourceObjectApiName__c',
            'SourceOrgId__c',
            'SourceOrgName__c',
            'SourceRecordId__c',
            'SourceRecordName__c'
        },
        'Security_Asset_Usage__c' => new Set<String>{
            'AssigneeDisplayName__c',
            'AssignmentKey__c',
            'CorrelationId__c',
            'Evidence__c',
            'FunctionalRole__c',
            'LicenceName__c',
            'ProfileName__c',
            'SourceObjectApiName__c',
            'SourceRecordId__c',
            'UserLicence__c',
            'Username__c'
        },
        'Security_Asset__c' => new Set<String>{
            'Name',
            'AssetKey__c',
            'BusinessDescription__c',
            'CommercialComments__c',
            'ContractLink__c',
            'CurrentSnapshotHash__c',
            'ExternalAppUrl__c',
            'IntegrationUsername__c',
            'Notes__c',
            'ProviderContact__c',
            'Purpose__c',
            'RequiredFunctionalRoles__c',
            'SecurityNotes__c',
            'SourceObjectApiName__c',
            'SourceRecordId__c',
            'SourceRecordName__c',
            'UsedByDepartment__c',
            'Vendor__c'
        },
        'Security_Finding__c' => new Set<String>{
            'AcceptedRiskReason__c',
            'CanonicalDomain__c',
            'CorrelationId__c',
            'Country__c',
            'Evidence__c',
            'FindingFingerprint__c',
            'FindingKey__c',
            'FunctionalRole__c',
            'LoginStatus__c',
            'LoginType__c',
            'Recommendation__c',
            'Review_Notes__c',
            'ScannerFamilyKey__c',
            'SourceObjectApiName__c',
            'SourceRecordId__c',
            'SourceRecordName__c',
            'SubjectUsername__c',
            'Title__c'
        },
        'Security_Metric__c' => new Set<String>{
            'Evidence__c',
            'MetricKey__c',
            'MetricLabel__c',
            'Recommendation__c',
            'TextValue__c'
        },
        'Security_Observatory_Config__c' => new Set<String>{
            'Name',
            'ScheduledScanLastMessage__c'
        },
        'Security_SBS_Control__c' => new Set<String>{
            'Name',
            'Category_Label__c',
            'Control_Key__c',
            'Control_Title__c',
            'Domain_Label__c',
            'Registry_Control_Key__c',
            'Scanner_Family_Key__c',
            'Scanner_Family_Keys__c'
        },
        'Security_SBS_Registry__c' => new Set<String>{
            'Name',
            'Registry_Key__c',
            'Source_Label__c',
            'Version_Label__c'
        },
        'Security_SBS_Upload_Audit__c' => new Set<String>{
            'Outcome_Message__c',
            'Outcome_Reason_Code__c',
            'Registry_Key__c',
            'Resulting_Version_Label__c'
        },
        'Security_Scan_Detail__c' => new Set<String>{
            'ApiType__c',
            'Application__c',
            'Browser__c',
            'CountryIso__c',
            'DetailKey__c',
            'DetailType__c',
            'Evidence__c',
            'FindingKey__c',
            'LoginType__c',
            'MetricKey__c',
            'Platform__c',
            'ProfileName__c',
            'Recommendation__c',
            'RiskLevel__c',
            'ScannerFamilyKey__c',
            'Section__c',
            'SourceObjectApiName__c',
            'SourceRecordId__c',
            'SourceRecordName__c',
            'Status__c',
            'SubjectName__c',
            'SubjectUsername__c',
            'UserType__c'
        },
        'Security_Scan__c' => new Set<String>{
            'CorrelationId__c',
            'Retention_Baseline_Key__c',
            'Retention_Baseline_Reason__c',
            'SBS_Registry_Key__c',
            'SBS_Registry_Version__c',
            'SourceOrgId__c',
            'SourceOrgName__c',
            'Summary__c'
        },
        'Security_Source_Org__c' => new Set<String>{
            'Name',
            'Notes__c',
            'Org_Alias__c',
            'Org_Id__c',
            'Raw_Organization_Type__c'
        }
    };
    // END PRODUCT FIELD POLICY

    // Field lengths use schema describes, cached per type for the transaction.
    private static Map<Schema.SObjectType, Map<String, Integer>> textLengthsByType = new Map<Schema.SObjectType, Map<String, Integer>>();

    public static void sanitiseRecords(List<SObject> records) {
        if (records == null) {
            return;
        }
        for (SObject record : records) {
            if (record == null) {
                continue;
            }
            Schema.SObjectType recordType = record.getSObjectType();
            Schema.DescribeSObjectResult objectDescription = recordType.getDescribe();
            String objectName = objectDescription.getLocalName();
            if (!PRODUCT_TEXT_FIELDS.containsKey(objectName))
                continue;
            if (!textLengthsByType.containsKey(recordType)) {
                Map<String, Integer> lengths = new Map<String, Integer>();
                Set<String> fieldApiNames = new Set<String>();
                List<Schema.DescribeFieldResult> fieldDescriptions = new List<Schema.DescribeFieldResult>();
                for (
                    Schema.SObjectField field : recordType.getDescribe()
                        .fields.getMap()
                        .values()
                ) {
                    Schema.DescribeFieldResult description = field.getDescribe();
                    fieldDescriptions.add(description);
                    fieldApiNames.add(description.getName().toLowerCase());
                }
                for (
                    Schema.DescribeFieldResult description : fieldDescriptions
                ) {
                    if (
                        !isProductOwnedField(
                            objectDescription.getName(),
                            objectName,
                            description.getName(),
                            description.getLocalName()
                        ) ||
                        !PRODUCT_TEXT_FIELDS.get(objectName)
                            .contains(description.getLocalName())
                    )
                        continue;
                    if (
                        description.isCalculated() || description.isAutoNumber()
                    ) {
                        continue;
                    }
                    Schema.DisplayType fieldType = description.getType();
                    if (
                        fieldType == Schema.DisplayType.String ||
                        fieldType == Schema.DisplayType.TextArea ||
                        fieldType == Schema.DisplayType.Email ||
                        fieldType == Schema.DisplayType.Url ||
                        fieldType == Schema.DisplayType.Phone ||
                        ((fieldType == Schema.DisplayType.Picklist ||
                        fieldType == Schema.DisplayType.MultiPicklist) &&
                        !description.isRestrictedPicklist()) ||
                        fieldType == Schema.DisplayType.EncryptedString
                    ) {
                        lengths.put(
                            description.getName(),
                            description.getLength()
                        );
                        if (
                            isUnambiguousFieldAlias(
                                description.getName(),
                                description.getLocalName(),
                                fieldApiNames
                            )
                        ) {
                            lengths.put(
                                description.getLocalName(),
                                description.getLength()
                            );
                        }
                    }
                }
                textLengthsByType.put(recordType, lengths);
            }
            Map<String, Integer> lengths = textLengthsByType.get(recordType);
            Map<String, Object> populated = record.getPopulatedFieldsAsMap();
            String prefix = objectDescription.getName()
                .substringBefore(objectName);
            for (String fieldName : populated.keySet()) {
                if (
                    !lengths.containsKey(fieldName) ||
                    !(populated.get(fieldName) instanceof String)
                ) {
                    continue;
                }
                String original = (String) populated.get(fieldName);
                String localFieldName = fieldName;
                if (
                    !String.isBlank(prefix) && localFieldName.startsWith(prefix)
                )
                    localFieldName = localFieldName.substring(prefix.length());
                if (
                    objectName == 'Security_SBS_Control__c' &&
                    (localFieldName == 'Registry_Control_Key__c' ||
                    localFieldName == 'Name') &&
                    SecuritySbsRegistryLoadService.isCurrentSupportedControlIdentity(
                        original,
                        ((Security_SBS_Control__c) record).Control_Key__c
                    )
                )
                    continue;
                String safeValue = redact(original);
                if (safeValue != original) {
                    Integer fieldLength = lengths.get(fieldName);
                    record.put(
                        fieldName,
                        fieldLength > 0
                            ? safeValue.left(fieldLength)
                            : safeValue
                    );
                }
            }
        }
    }

    // Final bounded Aura DTO boundary, after the existing CRUD/FLS/user-mode read.
    // Preserve the original typed response when no literal is present.
    public static Object sanitiseDto(Object response, Type responseType) {
        if (response == null) {
            return null;
        }
        String original = JSON.serialize(response);
        Object untyped = JSON.deserializeUntyped(original);
        List<Object> root = new List<Object>{ untyped };
        Boolean changed = sanitiseUntypedRoot(root);
        if (!changed) {
            return response;
        }
        return JSON.deserialize(JSON.serialize(root[0]), responseType);
    }

    @TestVisible
    private static Boolean sanitiseUntypedRoot(List<Object> root) {
        List<DtoWalkFrame> pending = new List<DtoWalkFrame>{
            new DtoWalkFrame(null, root, null, 0, root[0])
        };
        Boolean changed = false;

        while (!pending.isEmpty()) {
            DtoWalkFrame frame = pending.remove(pending.size() - 1);
            Object value = frame.value;
            if (value instanceof String) {
                String originalValue = (String) value;
                String safeValue = redactDtoLeaf(originalValue);
                if (safeValue != originalValue) {
                    frame.replaceValue(safeValue);
                    changed = true;
                }
                continue;
            }
            if (value instanceof List<Object>) {
                List<Object> items = (List<Object>) value;
                for (Integer index = 0; index < items.size(); index++) {
                    pending.add(
                        new DtoWalkFrame(null, items, null, index, items[index])
                    );
                }
                continue;
            }
            if (!(value instanceof Map<String, Object>)) {
                continue;
            }

            Map<String, Object> sourceMap = (Map<String, Object>) value;
            Map<String, Object> walkedMap = sourceMap;
            Map<String, String> sanitisedKeys = new Map<String, String>();
            Boolean mapKeyChanged = false;
            for (String key : sourceMap.keySet()) {
                String safeKey = redactDtoLeaf(key);
                if (safeKey != key) {
                    mapKeyChanged = true;
                    changed = true;
                    sanitisedKeys.put(key, safeKey);
                }
            }
            if (mapKeyChanged) {
                walkedMap = new Map<String, Object>();
                for (String key : sourceMap.keySet()) {
                    String safeKey = sanitisedKeys.containsKey(key)
                        ? sanitisedKeys.get(key)
                        : key;
                    if (walkedMap.containsKey(safeKey)) {
                        throw sanitisationFailure();
                    }
                    walkedMap.put(safeKey, sourceMap.get(key));
                }
                frame.replaceValue(walkedMap);
            }
            for (String key : walkedMap.keySet()) {
                pending.add(
                    new DtoWalkFrame(
                        walkedMap,
                        null,
                        key,
                        null,
                        walkedMap.get(key)
                    )
                );
            }
        }

        return changed;
    }

    private static String redactDtoLeaf(String value) {
        return redact(value);
    }

    private static AuraHandledException sanitisationFailure() {
        AuraHandledException failure = new AuraHandledException(
            SANITISATION_FAILURE_MESSAGE
        );
        failure.setMessage(SANITISATION_FAILURE_MESSAGE);
        return failure;
    }

    public static String redact(String value) {
        if (
            String.isBlank(value) ||
            (!value.contains('.') && !value.contains(':'))
        ) {
            return value;
        }

        String output = redactIpv6(value);
        List<String> parts = new List<String>();
        Integer cursor = 0;
        Boolean redactedIpv4 = false;
        for (
            Integer windowStart = 0;
            windowStart < output.length();
            windowStart += WINDOW_START_COUNT
        ) {
            Integer windowEnd = Math.min(
                output.length(),
                windowStart + WINDOW_START_COUNT + IPV4_WINDOW_OVERLAP
            );
            Matcher matcher = IPV4_CANDIDATE_PATTERN.matcher(
                output.substring(windowStart, windowEnd)
            );
            while (matcher.find()) {
                Integer localStart = matcher.start();
                if (localStart >= WINDOW_START_COUNT)
                    break;
                Integer globalStart = windowStart + localStart;
                if (globalStart < cursor)
                    continue;
                String candidate = longestIpv4Prefix(matcher.group(1));
                if (
                    candidate == null ||
                    isProductVersion(output, globalStart, candidate)
                )
                    continue;
                parts.add(output.substring(cursor, globalStart));
                parts.add(REDACTED);
                cursor = globalStart + candidate.length();
                redactedIpv4 = true;
            }
        }
        if (redactedIpv4) {
            parts.add(output.substring(cursor));
            output = String.join(parts, '');
        }
        return output.replace('[[redacted]]', REDACTED);
    }

    private static String longestIpv4Prefix(String candidate) {
        // Discovery captures at most 15 chars; retry only the final octet.
        for (
            Integer endIndex = candidate.length();
            endIndex > candidate.lastIndexOf('.') + 1;
            endIndex--
        ) {
            String prefix = candidate.substring(0, endIndex);
            if (isIpv4Literal(prefix))
                return prefix;
        }
        return null;
    }

    private static String longestIpv6Prefix(String candidate) {
        // A non-compressed IPv6 literal needs eight address units. A dotted
        // IPv4 tail supplies two units; timestamps and other short colon text
        // cannot become valid by retrying progressively shorter prefixes.
        if (!candidate.contains('::')) {
            Integer addressUnits = candidate.split(':').size();
            if (candidate.contains('.')) {
                addressUnits++;
            }
            if (addressUnits < 8) {
                return null;
            }
        }
        // Explicit N1 text convention: an alphabetic suffix on a numeric final
        // hextet stays text, even when a-f could form a longer valid address.
        // Accept that split only when the complete shorter prefix validates.
        if (!candidate.contains('.')) {
            String tail = candidate.substring(candidate.lastIndexOf(':') + 1);
            Matcher suffix = NUMERIC_HEXTET_SUFFIX.matcher(tail);
            if (suffix.matches()) {
                String prefix =
                    candidate.substring(0, candidate.length() - tail.length()) +
                    suffix.group(1);
                if (isIpv6Literal(prefix))
                    candidate = prefix;
            }
        }
        // IPv6 with a dotted tail is at most 45 chars. Every retry is bounded
        // and independently validated; input length cannot expand this loop.
        for (
            Integer endIndex = Math.min(45, candidate.length());
            endIndex > 1;
            endIndex--
        ) {
            String prefix = candidate.substring(0, endIndex);
            if (
                !isIpv6Literal(prefix) ||
                !IPV6_HEXTET_CONTENT_PATTERN.matcher(prefix).find()
            )
                continue;
            return prefix;
        }
        return null;
    }

    @TestVisible
    private static Boolean isUnambiguousFieldAlias(
        String fieldApiName,
        String fieldLocalName,
        Set<String> fieldApiNames
    ) {
        // A subscriber can create an unqualified field whose API name equals a
        // package field's local alias. Never put that alias in the write cache.
        return fieldApiName == fieldLocalName ||
            !fieldApiNames.contains(fieldLocalName.toLowerCase());
    }

    @TestVisible
    private static Boolean isProductOwnedField(
        String objectApiName,
        String objectLocalName,
        String fieldApiName,
        String fieldLocalName
    ) {
        if (
            String.isBlank(objectApiName) ||
            String.isBlank(objectLocalName) ||
            String.isBlank(fieldApiName) ||
            String.isBlank(fieldLocalName) ||
            !objectApiName.endsWith(objectLocalName)
        )
            return false;
        String prefix = objectApiName.substring(
            0,
            objectApiName.length() - objectLocalName.length()
        );
        // Standard Name belongs to the object. Custom fields must share the
        // object's namespace; the explicit schema contract also applies in dev.
        return fieldApiName == 'Name' ||
            (fieldLocalName.endsWith('__c') &&
            fieldApiName == prefix + fieldLocalName);
    }

    // Shared with JS/guard: 48 preceding chars, adjacent semantic label (max 12
    // separator chars), or paired code ticks; deny IP labels in the -32/+16 window.
    private static Boolean isProductVersion(
        String value,
        Integer index,
        String candidate
    ) {
        if (!VERSION_SERIES.matcher(candidate).matches())
            return false;
        String before = value.substring(Math.max(0, index - 48), index);
        String after = value.substring(
            index + candidate.length(),
            Math.min(value.length(), index + candidate.length() + 48)
        );
        String around = value.substring(
            Math.max(0, index - 32),
            Math.min(value.length(), index + candidate.length() + 16)
        );
        return !IP_CONTEXT.matcher(around).find() &&
            (VERSION_CONTEXT.matcher(before).find() ||
            (before.endsWith('`') &&
            (after.startsWith('`') ||
            VERSION_RANGE_AFTER.matcher(after).find())) ||
            (after.startsWith('`') &&
            VERSION_RANGE_BEFORE.matcher(before).find()));
    }

    private static String redactIpv6(String value) {
        List<String> segments = new List<String>();
        Integer cursor = 0;
        Boolean redactedAny = false;

        for (
            Integer windowStart = 0;
            windowStart < value.length();
            windowStart += WINDOW_START_COUNT
        ) {
            Integer windowEnd = Math.min(
                value.length(),
                windowStart + WINDOW_START_COUNT + IPV6_WINDOW_OVERLAP
            );
            Matcher candidateMatcher = IPV6_CANDIDATE_PATTERN.matcher(
                value.substring(windowStart, windowEnd)
            );
            while (candidateMatcher.find()) {
                Integer localStart = candidateMatcher.start();
                if (localStart >= WINDOW_START_COUNT)
                    break;
                Integer globalStart = windowStart + localStart;
                if (globalStart < cursor)
                    continue;
                String candidate = longestIpv6Prefix(candidateMatcher.group(1));
                if (candidate == null)
                    continue;

                segments.add(value.substring(cursor, globalStart));
                segments.add(REDACTED);
                cursor = globalStart + candidate.length();
                Matcher zone = ZONE_PATTERN.matcher(value.substring(cursor));
                if (zone.find())
                    cursor += zone.end();
                redactedAny = true;
            }
        }

        if (!redactedAny) {
            return value;
        }

        segments.add(value.substring(cursor));
        return String.join(segments, '');
    }

    @TestVisible
    private static Boolean isIpv6Literal(String candidate) {
        if (String.isBlank(candidate)) {
            return false;
        }

        String address = candidate;
        Integer zoneIndex = address.indexOf('%');
        if (zoneIndex >= 0) {
            address = address.substring(0, zoneIndex);
        }

        if (
            !address.contains(':') ||
            address.contains(':::') ||
            (address.startsWith(':') && !address.startsWith('::')) ||
            (address.endsWith(':') && !address.endsWith('::'))
        ) {
            return false;
        }

        Integer compressionIndex = address.indexOf('::');
        Boolean compressed = compressionIndex >= 0;
        if (
            compressed && address.substring(compressionIndex + 2).contains('::')
        ) {
            return false;
        }

        Integer addressUnits = 0;
        Boolean ipv4TailSeen = false;
        for (String segment : address.split(':')) {
            if (String.isBlank(segment)) {
                continue;
            }

            if (segment.contains('.')) {
                if (ipv4TailSeen || !isIpv4Literal(segment)) {
                    return false;
                }
                ipv4TailSeen = true;
                addressUnits += 2;
            } else {
                if (
                    ipv4TailSeen || !HEXTET_PATTERN.matcher(segment).matches()
                ) {
                    return false;
                }
                addressUnits++;
            }
        }

        return compressed ? addressUnits < 8 : addressUnits == 8;
    }

    private static Boolean isIpv4Literal(String candidate) {
        List<String> octets = candidate.split('\\.');
        if (octets.size() != 4) {
            return false;
        }

        for (String octet : octets) {
            if (
                String.isBlank(octet) ||
                !IPV4_OCTET_PATTERN.matcher(octet).matches()
            ) {
                return false;
            }
            Integer value = Integer.valueOf(octet);
            if (value < 0 || value > 255) {
                return false;
            }
        }
        return true;
    }
}
