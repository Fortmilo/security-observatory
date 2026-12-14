const DEFAULT_ADMIN_CONFIGURATION_SETUP_PATH =
  "Settings → Evidence detail level → Save settings";
const ADMIN_CONFIGURATION_SAFE_VALUE_HELP =
  "Saved value is the organisation setting. Currently applied is the value used after validation and safety limits.";

export const SETTINGS_EVIDENCE_LEVEL_OPTIONS = [
  {
    label: "TopIssues — highest-value evidence only",
    value: "TopIssues"
  },
  {
    label: "Balanced — adds safe drill-down evidence",
    value: "Balanced"
  },
  {
    label: "Everything — full detail, largest footprint",
    value: "Everything"
  }
];
export const SETTINGS_SCAN_CADENCE_OPTIONS = [
  { label: "Manual", value: "Manual" },
  { label: "Monthly", value: "Monthly" },
  { label: "Weekly", value: "Weekly" }
];

const ADMIN_CONFIGURATION_FIELDS = [
  {
    key: "configuredExposureLevel",
    configuredField: "configuredExposureLevel",
    effectiveField: "effectiveExposureLevel",
    label: "Evidence detail level",
    definition:
      "Controls how much sanitised evidence detail is retained. All scanner families still run.",
    type: "text",
    warningFlag: "warnExposureEverything"
  },
  {
    key: "configuredScanCadence",
    configuredField: "configuredScanCadence",
    effectiveField: "effectiveScanCadence",
    label: "Intended scan cadence",
    definition:
      "Captures the intended operating rhythm for Security Observatory scans.",
    type: "text"
  },
  {
    key: "configuredAllowEverythingInProduction",
    configuredField: "configuredAllowEverythingInProduction",
    effectiveField: "effectiveAllowEverythingInProduction",
    label: "Allow full-detail evidence in Production",
    definition:
      "Permits full-detail retained evidence in Production only when explicitly enabled.",
    type: "boolean",
    trueLabel: "Enabled",
    falseLabel: "Disabled",
    warningFlag: "warnAllowEverythingInProduction",
    productionOnly: true
  }
];

const ADMIN_CONFIGURATION_EXPOSURE_DEFINITIONS = [
  {
    key: "TopIssues",
    label: "TopIssues",
    definition:
      "highest-value sanitised evidence only; all scanner families still run"
  },
  {
    key: "Balanced",
    label: "Balanced",
    definition: "adds safe drill-down evidence; all scanner families still run"
  },
  {
    key: "Everything",
    label: "Everything",
    definition:
      "retains full detail with the largest footprint; all scanner families still run"
  }
];

export function formatAdminConfigurationValue({ value, field, formatValue }) {
  if (value === null || value === undefined || value === "") {
    return "Not set";
  }

  if (field?.type === "boolean") {
    return value === true
      ? field.trueLabel || "Enabled"
      : field.falseLabel || "Disabled";
  }

  if (field?.type === "number") {
    const safeFormatValue =
      typeof formatValue === "function"
        ? formatValue
        : (v) => Number(v).toLocaleString("en-GB");
    return safeFormatValue(value);
  }

  return String(value);
}

export function buildAdminConfigurationWarnings(adminConfiguration) {
  const warningMessages = [...(adminConfiguration?.warnings || [])];

  if (adminConfiguration?.warnExposureEverything) {
    warningMessages.push(
      "Evidence detail level is set to Everything. It retains full-detail sanitised evidence, has the largest storage footprint, and all scanner families still run."
    );
  }

  if (
    adminConfiguration?.orgClassification === "Production" &&
    adminConfiguration?.warnAllowEverythingInProduction
  ) {
    warningMessages.push(
      "Allow full-detail evidence in Production is enabled. Full-detail retained evidence still requires the explicit Production override."
    );
  }

  return Array.from(new Set(warningMessages.filter(Boolean)));
}

export function hasAdminConfigurationWarnings(adminConfiguration) {
  return buildAdminConfigurationWarnings(adminConfiguration).length > 0;
}

export function buildAdminConfigurationStatusLabel({
  isAdminConfigurationLoading,
  adminConfigurationError,
  adminConfiguration
}) {
  if (isAdminConfigurationLoading) {
    return "Loading";
  }

  if (adminConfigurationError || adminConfiguration?.usingFallback === true) {
    return "Review required";
  }

  if (
    adminConfiguration?.runtimeOverrideFound === true &&
    adminConfiguration?.configuredIsActive === true
  ) {
    return "Organisation settings";
  }

  if (adminConfiguration) {
    return "Installed defaults";
  }

  return "Not loaded";
}

export function buildAdminConfigurationStatusClass({
  isAdminConfigurationLoading,
  adminConfigurationError,
  adminConfiguration
}) {
  if (isAdminConfigurationLoading) {
    return "comparison-status comparison-status-loading";
  }

  if (adminConfigurationError || adminConfiguration?.usingFallback === true) {
    return "comparison-status comparison-status-warning";
  }

  if (adminConfiguration) {
    return "comparison-status comparison-status-ready";
  }

  return "comparison-status comparison-status-unavailable";
}

export function buildAdminConfigurationRows({
  adminConfiguration,
  formatValue
}) {
  return ADMIN_CONFIGURATION_FIELDS.filter(
    (field) =>
      field.productionOnly !== true ||
      adminConfiguration?.orgClassification === "Production"
  ).map((field) => {
    const configuredValue = adminConfiguration?.[field.configuredField];
    const effectiveValue = adminConfiguration?.[field.effectiveField];
    const configuredDisplay = formatAdminConfigurationValue({
      value: configuredValue,
      field,
      formatValue
    });
    const effectiveDisplay = formatAdminConfigurationValue({
      value: effectiveValue,
      field,
      formatValue
    });
    const isWarning =
      adminConfiguration?.[field.warningFlag] === true ||
      configuredDisplay !== effectiveDisplay;

    return {
      key: field.key,
      label: field.label,
      definition: field.definition,
      helpDataId: `${field.key}-help`,
      helpText: `${ADMIN_CONFIGURATION_SAFE_VALUE_HELP} Source: configured value and effective safe value.`,
      configuredDisplay,
      effectiveDisplay,
      cardClass: isWarning
        ? "section-card admin-configuration-card admin-configuration-card-warning"
        : "section-card admin-configuration-card"
    };
  });
}

export function getAdminConfigurationSetupPath(adminConfiguration) {
  const setupPath =
    adminConfiguration?.setupEditPath || DEFAULT_ADMIN_CONFIGURATION_SETUP_PATH;
  return String(setupPath).replace(/ -> /gu, " → ");
}

export function getAdminConfigurationExposureDefinitions() {
  return ADMIN_CONFIGURATION_EXPOSURE_DEFINITIONS;
}

export function hasAdminConfiguration(adminConfiguration) {
  return Boolean(adminConfiguration);
}
