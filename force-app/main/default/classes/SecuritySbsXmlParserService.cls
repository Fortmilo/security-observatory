public inherited sharing class SecuritySbsXmlParserService {
    public static final Integer MAX_INPUT_CHARACTERS = 1048576;
    public static final String MAX_INPUT_SIZE_LABEL = '1 MB (1,048,576 bytes)';
    public static final Integer MAX_CONTROL_COUNT = 500;

    public static final String COVERAGE_STATUS_AUTOMATED = 'Automated';
    public static final String COVERAGE_STATUS_PARTIAL_EVIDENCE = 'Partial Evidence';
    public static final String COVERAGE_STATUS_MANUAL_REQUIRED = 'Manual Required';
    public static final String COVERAGE_STATUS_NOT_COVERED = 'Not Covered';
    public static final String COVERAGE_STATUS_EXTENDED_CHECK = 'Extended Check';
    public static final String COVERAGE_STATUS_NOT_EVALUATED = 'Not Evaluated';

    private static final String FIXTURE_ROOT_ELEMENT_NAME = 'sbsRegistryFixture';
    private static final String OFFICIAL_ROOT_ELEMENT_NAME = 'sbs_benchmark';
    private static final String OFFICIAL_SOURCE_LABEL = 'Official SBS XML release';
    private static final Integer VERSION_LABEL_MAX_LENGTH = 80;
    private static final Integer SOURCE_LABEL_MAX_LENGTH = 120;
    private static final Integer CONTROL_KEY_MAX_LENGTH = 120;
    private static final Integer CONTROL_TITLE_MAX_LENGTH = 255;
    private static final Integer DOMAIN_LABEL_MAX_LENGTH = 120;
    private static final Integer CATEGORY_LABEL_MAX_LENGTH = 120;
    private static final Integer COVERAGE_STATUS_MAX_LENGTH = 40;
    private static final Integer SCANNER_FAMILY_KEY_MAX_LENGTH = 80;
    private static final Integer DISPLAY_ORDER_MAX_LENGTH = 18;
    private static final Integer ERROR_VALUE_MAX_LENGTH = 80;

    private static final Set<String> ALLOWED_ROOT_CHILDREN = new Set<String>{
        'versionLabel',
        'sourceLabel',
        'controls'
    };
    private static final Set<String> ALLOWED_CONTROL_CHILDREN = new Set<String>{
        'controlKey',
        'title',
        'domain',
        'category',
        'coverageStatus',
        'scannerFamilyKey',
        'displayOrder'
    };
    private static final Set<String> ALLOWED_COVERAGE_STATUSES = new Set<String>{
        COVERAGE_STATUS_AUTOMATED,
        COVERAGE_STATUS_PARTIAL_EVIDENCE,
        COVERAGE_STATUS_MANUAL_REQUIRED,
        COVERAGE_STATUS_NOT_COVERED,
        COVERAGE_STATUS_EXTENDED_CHECK,
        COVERAGE_STATUS_NOT_EVALUATED
    };

    public class ParserValidationException extends Exception {
    }

    public class ParsedRegistry {
        @AuraEnabled
        public String versionLabel;
        @AuraEnabled
        public String sourceLabel;
        @AuraEnabled
        public Integer controlCount;
        @AuraEnabled
        public List<ParsedControl> controls;

        private ParsedRegistry() {
            this.controlCount = 0;
            this.controls = new List<ParsedControl>();
        }
    }

    public class ParsedControl {
        @AuraEnabled
        public String controlKey;
        @AuraEnabled
        public String controlTitle;
        @AuraEnabled
        public String domainLabel;
        @AuraEnabled
        public String categoryLabel;
        @AuraEnabled
        public String coverageStatus;
        @AuraEnabled
        public String scannerFamilyKey;
        @AuraEnabled
        public Integer displayOrder;
    }

    public static ParsedRegistry parse(String xmlInput) {
        String xmlText = requireSafeXmlEnvelope(xmlInput);
        Dom.XmlNode root = parseRootElement(xmlText);
        String rootElementName = getLocalElementName(root);

        if (rootElementName == FIXTURE_ROOT_ELEMENT_NAME) {
            return parseFixtureRegistry(root);
        }

        if (rootElementName == OFFICIAL_ROOT_ELEMENT_NAME) {
            return parseOfficialRegistry(root);
        }

        throwValidation('Unsupported SBS XML structure.');
        return null;
    }

    private static ParsedRegistry parseFixtureRegistry(Dom.XmlNode root) {
        validateAllowedChildren(root, ALLOWED_ROOT_CHILDREN, 'registry root');

        ParsedRegistry registry = new ParsedRegistry();
        registry.versionLabel = sanitiseRequiredText(
            getChildText(root, 'versionLabel'),
            VERSION_LABEL_MAX_LENGTH,
            'Missing version label.'
        );
        registry.sourceLabel = sanitiseRequiredText(
            getChildText(root, 'sourceLabel'),
            SOURCE_LABEL_MAX_LENGTH,
            'Missing source label.'
        );

        Dom.XmlNode controlsNode = getDirectChildElement(root, 'controls');
        if (controlsNode == null) {
            throwValidation('Missing controls container.');
        }

        Set<String> seenControlKeys = new Set<String>();
        for (Dom.XmlNode child : controlsNode.getChildElements()) {
            if (getLocalElementName(child) != 'control') {
                throwValidation('Unexpected controls child element.');
            }

            registry.controls.add(parseControl(child, seenControlKeys));
            if (registry.controls.size() > MAX_CONTROL_COUNT) {
                throwValidation('SBS XML includes too many controls.');
            }
        }

        if (registry.controls.isEmpty()) {
            throwValidation('No controls were parsed.');
        }

        registry.controlCount = registry.controls.size();
        return registry;
    }

    private static ParsedRegistry parseOfficialRegistry(Dom.XmlNode root) {
        ParsedRegistry registry = new ParsedRegistry();
        registry.versionLabel = buildOfficialVersionLabel(root);
        registry.sourceLabel = OFFICIAL_SOURCE_LABEL;

        Dom.XmlNode controlsNode = getDirectChildElement(root, 'controls');
        if (controlsNode == null) {
            throwValidation('Unsupported SBS XML structure.');
        }

        Set<String> seenControlKeys = new Set<String>();
        Integer displayOrder = 1;
        for (Dom.XmlNode categoryNode : controlsNode.getChildElements()) {
            if (getLocalElementName(categoryNode) != 'category') {
                throwValidation('Unsupported SBS XML structure.');
            }

            String categoryName = sanitiseText(
                getChildText(categoryNode, 'name'),
                CATEGORY_LABEL_MAX_LENGTH
            );

            for (Dom.XmlNode child : categoryNode.getChildElements()) {
                if (getLocalElementName(child) != 'control') {
                    continue;
                }

                registry.controls.add(
                    parseOfficialControl(
                        child,
                        categoryName,
                        seenControlKeys,
                        displayOrder
                    )
                );
                displayOrder++;

                if (registry.controls.size() > MAX_CONTROL_COUNT) {
                    throwValidation('SBS XML includes too many controls.');
                }
            }
        }

        if (registry.controls.isEmpty()) {
            throwValidation('No controls were parsed.');
        }

        validateOfficialControlTotal(root, registry.controls.size());
        registry.controlCount = registry.controls.size();
        return registry;
    }

    private static String buildOfficialVersionLabel(Dom.XmlNode root) {
        Dom.XmlNode metadataNode = getDirectChildElement(root, 'metadata');
        String metadataVersionValue = metadataNode == null
            ? null
            : getChildText(metadataNode, 'version');
        String rootVersionValue = getAttributeText(root, 'version');
        String safeMetadataVersion = sanitiseRequiredText(
            metadataVersionValue,
            VERSION_LABEL_MAX_LENGTH,
            'Missing official metadata version.'
        );
        String safeRootVersion = sanitiseRequiredText(
            rootVersionValue,
            VERSION_LABEL_MAX_LENGTH,
            'Missing official root version.'
        );
        if (safeRootVersion != safeMetadataVersion) {
            throwValidation('Official SBS version values do not match.');
        }

        if (!safeRootVersion.toLowerCase().startsWith('v')) {
            safeRootVersion = 'v' + safeRootVersion;
        }

        return sanitiseRequiredText(
            safeRootVersion,
            VERSION_LABEL_MAX_LENGTH,
            'Missing version label.'
        );
    }

    private static ParsedControl parseOfficialControl(
        Dom.XmlNode controlNode,
        String categoryName,
        Set<String> seenControlKeys,
        Integer displayOrder
    ) {
        ParsedControl control = new ParsedControl();
        control.controlKey = sanitiseRequiredText(
            getAttributeText(controlNode, 'id'),
            CONTROL_KEY_MAX_LENGTH,
            'Control id is required.'
        );
        if (seenControlKeys.contains(control.controlKey)) {
            throwValidation('Duplicate control id.');
        }
        seenControlKeys.add(control.controlKey);

        control.controlTitle = sanitiseText(
            getChildText(controlNode, 'title'),
            CONTROL_TITLE_MAX_LENGTH
        );
        control.domainLabel = sanitiseText(
            categoryName,
            DOMAIN_LABEL_MAX_LENGTH
        );
        control.categoryLabel = sanitiseText(
            categoryName,
            CATEGORY_LABEL_MAX_LENGTH
        );
        control.coverageStatus = COVERAGE_STATUS_NOT_EVALUATED;
        control.scannerFamilyKey = null;
        control.displayOrder = displayOrder;
        return control;
    }

    private static void validateOfficialControlTotal(
        Dom.XmlNode root,
        Integer parsedControlCount
    ) {
        Dom.XmlNode metadataNode = getDirectChildElement(root, 'metadata');
        Dom.XmlNode totalControlsNode = metadataNode == null
            ? null
            : getDirectChildElement(metadataNode, 'total_controls');
        if (totalControlsNode == null) {
            throwValidation('Declared control total is required.');
        }

        Integer expectedControlCount = parseSafeInteger(
            totalControlsNode.getText()
        );
        if (
            expectedControlCount == null ||
            expectedControlCount != parsedControlCount
        ) {
            throwValidation('Control count mismatch.');
        }
    }

    private static String requireSafeXmlEnvelope(String xmlInput) {
        if (String.isBlank(xmlInput)) {
            throwValidation('SBS XML input is required.');
        }

        if (xmlInput.length() > MAX_INPUT_CHARACTERS) {
            throwValidation(maxInputSizeMessage());
        }

        String normalisedInput = xmlInput.toLowerCase();
        if (
            normalisedInput.contains('<!doctype') ||
            normalisedInput.contains('<!entity')
        ) {
            throwValidation(
                'SBS XML contains unsupported declaration content.'
            );
        }

        return xmlInput.trim();
    }

    private static Dom.XmlNode parseRootElement(String xmlText) {
        try {
            Dom.Document document = new Dom.Document();
            document.load(xmlText);
            Dom.XmlNode root = document.getRootElement();
            if (root == null) {
                throwValidation('SBS XML root is missing.');
            }
            return root;
        } catch (ParserValidationException ex) {
            throw ex;
        } catch (Exception ex) {
            throwValidation('SBS XML is malformed or unsupported.');
        }

        throwValidation('SBS XML is malformed or unsupported.');
        return null;
    }

    private static ParsedControl parseControl(
        Dom.XmlNode controlNode,
        Set<String> seenControlKeys
    ) {
        validateAllowedChildren(
            controlNode,
            ALLOWED_CONTROL_CHILDREN,
            'control row'
        );

        ParsedControl control = new ParsedControl();
        control.controlKey = sanitiseRequiredText(
            getChildText(controlNode, 'controlKey'),
            CONTROL_KEY_MAX_LENGTH,
            'Control key is required.'
        );
        if (seenControlKeys.contains(control.controlKey)) {
            throwValidation(
                'Duplicate control key: ' +
                sanitiseText(control.controlKey, ERROR_VALUE_MAX_LENGTH)
            );
        }
        seenControlKeys.add(control.controlKey);

        control.controlTitle = sanitiseText(
            getChildText(controlNode, 'title'),
            CONTROL_TITLE_MAX_LENGTH
        );
        control.domainLabel = sanitiseText(
            getChildText(controlNode, 'domain'),
            DOMAIN_LABEL_MAX_LENGTH
        );
        control.categoryLabel = sanitiseText(
            getChildText(controlNode, 'category'),
            CATEGORY_LABEL_MAX_LENGTH
        );
        control.coverageStatus = normaliseCoverageStatus(
            getChildText(controlNode, 'coverageStatus')
        );
        control.scannerFamilyKey = sanitiseText(
            getChildText(controlNode, 'scannerFamilyKey'),
            SCANNER_FAMILY_KEY_MAX_LENGTH
        );
        control.displayOrder = parseDisplayOrder(
            getChildText(controlNode, 'displayOrder')
        );
        return control;
    }

    private static void validateAllowedChildren(
        Dom.XmlNode node,
        Set<String> allowedNames,
        String label
    ) {
        for (Dom.XmlNode child : node.getChildElements()) {
            if (!allowedNames.contains(getLocalElementName(child))) {
                throwValidation('Unexpected ' + label + ' element.');
            }
        }
    }

    private static String getChildText(Dom.XmlNode parentNode, String name) {
        Dom.XmlNode childNode = getDirectChildElement(parentNode, name);
        return childNode == null ? null : childNode.getText();
    }

    private static Dom.XmlNode getDirectChildElement(
        Dom.XmlNode parentNode,
        String localName
    ) {
        if (parentNode == null || String.isBlank(localName)) {
            return null;
        }

        for (Dom.XmlNode child : parentNode.getChildElements()) {
            if (getLocalElementName(child) == localName) {
                return child;
            }
        }
        return null;
    }

    private static String getLocalElementName(Dom.XmlNode node) {
        if (node == null || String.isBlank(node.getName())) {
            return null;
        }

        String elementName = node.getName();
        Integer namespaceDelimiterIndex = elementName.lastIndexOf(':');
        if (
            namespaceDelimiterIndex >= 0 &&
            namespaceDelimiterIndex < elementName.length() - 1
        ) {
            return elementName.substring(namespaceDelimiterIndex + 1);
        }
        return elementName;
    }

    private static String getAttributeText(Dom.XmlNode node, String name) {
        if (node == null || String.isBlank(name)) {
            return null;
        }
        return node.getAttribute(name, null);
    }

    private static String sanitiseRequiredText(
        String value,
        Integer maxLength,
        String errorMessage
    ) {
        String safeValue = sanitiseText(value, maxLength);
        if (String.isBlank(safeValue)) {
            throwValidation(errorMessage);
        }
        return safeValue;
    }

    private static String normaliseCoverageStatus(String coverageStatus) {
        String safeStatus = sanitiseText(
            coverageStatus,
            COVERAGE_STATUS_MAX_LENGTH
        );
        return ALLOWED_COVERAGE_STATUSES.contains(safeStatus)
            ? safeStatus
            : COVERAGE_STATUS_NOT_EVALUATED;
    }

    private static Integer parseDisplayOrder(String displayOrder) {
        return parseSafeInteger(displayOrder);
    }

    private static Integer parseSafeInteger(String value) {
        String safeInteger = sanitiseText(value, DISPLAY_ORDER_MAX_LENGTH);
        if (String.isBlank(safeInteger)) {
            return null;
        }

        if (safeInteger.replaceAll('[0-9]', '') != '') {
            return null;
        }

        try {
            return Integer.valueOf(safeInteger);
        } catch (Exception ex) {
            return null;
        }
    }

    private static String sanitiseText(String value, Integer maxLength) {
        if (String.isBlank(value)) {
            return null;
        }

        String safeValue = value.trim();
        safeValue = safeValue.replace('\r', ' ');
        safeValue = safeValue.replace('\n', ' ');
        safeValue = safeValue.replace('\t', ' ');
        safeValue = safeValue.replace('<', ' ');
        safeValue = safeValue.replace('>', ' ');
        safeValue = safeValue.replaceAll(
            '(?i)https?://[^\\s\\"]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)-----BEGIN [^-]+-----',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)-----END [^-]+-----',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)\\b(access[_-]?token|refresh[_-]?token|token|session[_-]?id|sessionid|client[_-]?secret|password|passwd|api[_-]?key|private key|credential|secret)\\b\\s*[:=]\\s*[^\\s\\"]+',
            '[redacted]'
        );
        safeValue = safeValue.replaceAll(
            '(?i)(access[_-]?token|refresh[_-]?token|token|session[_-]?id|sessionid|client[_-]?secret|password|passwd|api[_-]?key|private key|credential|secret)\\s*[:=]\\s*[^\\s\\"]+',
            '[redacted]'
        );
        while (safeValue.contains('  ')) {
            safeValue = safeValue.replace('  ', ' ');
        }
        safeValue = SecurityIpAddressSanitizer.redact(safeValue.trim());

        if (String.isBlank(safeValue)) {
            return null;
        }

        return safeValue.length() > maxLength
            ? safeValue.substring(0, maxLength)
            : safeValue;
    }

    private static void throwValidation(String message) {
        throw new ParserValidationException(message);
    }

    private static String maxInputSizeMessage() {
        return 'SBS XML input exceeds the maximum supported size of ' +
            MAX_INPUT_SIZE_LABEL +
            '.';
    }
}
