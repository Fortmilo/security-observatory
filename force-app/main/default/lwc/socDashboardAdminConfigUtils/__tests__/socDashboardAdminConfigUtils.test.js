import {
  SETTINGS_EVIDENCE_LEVEL_OPTIONS,
  buildAdminConfigurationRows,
  buildAdminConfigurationStatusClass,
  buildAdminConfigurationStatusLabel,
  buildAdminConfigurationWarnings,
  getAdminConfigurationExposureDefinitions,
  getAdminConfigurationSetupPath
} from "c/socDashboardAdminConfigUtils";

const ADMIN_CONFIGURATION = {
  orgClassification: "Sandbox",
  configuredIsActive: true,
  effectiveIsActive: true,
  configuredExposureLevel: "Everything",
  effectiveExposureLevel: "Everything",
  configuredScanCadence: "Monthly",
  effectiveScanCadence: "Monthly",
  configuredRetentionCompletedScans: 3,
  effectiveRetentionCompletedScans: 3,
  configuredMaxRetentionCompletedScans: 3,
  effectiveMaxRetentionCompletedScans: 3,
  configuredPreserveMonthlyBaseline: true,
  effectivePreserveMonthlyBaseline: true,
  configuredAllowEverythingInProduction: true,
  effectiveAllowEverythingInProduction: true,
  warnExposureEverything: true,
  warnAllowEverythingInProduction: true,
  warnRetentionAboveMax: true,
  warnings: []
};

describe("c/socDashboardAdminConfigUtils truthful evidence settings", () => {
  it("keeps API values stable while describing retained evidence detail", () => {
    expect(SETTINGS_EVIDENCE_LEVEL_OPTIONS).toEqual([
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
    ]);
    expect(SETTINGS_EVIDENCE_LEVEL_OPTIONS.map(({ value }) => value)).toEqual([
      "TopIssues",
      "Balanced",
      "Everything"
    ]);
    expect(
      getAdminConfigurationExposureDefinitions().every(({ definition }) =>
        definition.includes("all scanner families still run")
      )
    ).toBe(true);
  });

  it("removes false retention rows and renders the Production row only for Production", () => {
    const sandboxRows = buildAdminConfigurationRows({
      adminConfiguration: ADMIN_CONFIGURATION
    });
    const productionRows = buildAdminConfigurationRows({
      adminConfiguration: {
        ...ADMIN_CONFIGURATION,
        orgClassification: "Production"
      }
    });

    expect(sandboxRows.map(({ key }) => key)).toEqual([
      "configuredExposureLevel",
      "configuredScanCadence"
    ]);
    expect(sandboxRows.map(({ key }) => key)).not.toEqual(
      expect.arrayContaining([
        "configuredRetentionCompletedScans",
        "configuredMaxRetentionCompletedScans",
        "configuredPreserveMonthlyBaseline",
        "configuredAllowEverythingInProduction"
      ])
    );
    expect(
      sandboxRows.find(({ key }) => key === "configuredExposureLevel")
    ).toMatchObject({
      label: "Evidence detail level",
      definition:
        "Controls how much sanitised evidence detail is retained. All scanner families still run."
    });
    expect(
      sandboxRows.find(({ key }) => key === "configuredScanCadence")
    ).toMatchObject({
      definition:
        "Captures the intended operating rhythm for Security Observatory scans."
    });
    expect(
      productionRows.find(
        ({ key }) => key === "configuredAllowEverythingInProduction"
      )
    ).toMatchObject({
      label: "Allow full-detail evidence in Production"
    });
  });

  it("uses the supported in-app settings path by default", () => {
    expect(getAdminConfigurationSetupPath()).toBe(
      "Settings → Evidence detail level → Save settings"
    );
    expect(getAdminConfigurationSetupPath()).toContain("Save settings");
    expect(getAdminConfigurationSetupPath()).not.toContain(
      "Custom Metadata Types"
    );
    expect(getAdminConfigurationSetupPath()).not.toContain("Manage Records");
  });

  it("uses source-state labels instead of a false read-only badge", () => {
    const statusFor = (overrides = {}) =>
      buildAdminConfigurationStatusLabel({
        isAdminConfigurationLoading: false,
        adminConfigurationError: undefined,
        adminConfiguration: { ...ADMIN_CONFIGURATION, ...overrides }
      });

    expect(
      statusFor({
        runtimeOverrideFound: false,
        configuredIsActive: null,
        usingFallback: false
      })
    ).toBe("Installed defaults");
    expect(
      statusFor({
        runtimeOverrideFound: true,
        configuredIsActive: false,
        usingFallback: false
      })
    ).toBe("Installed defaults");
    expect(
      statusFor({
        runtimeOverrideFound: true,
        configuredIsActive: true,
        usingFallback: false
      })
    ).toBe("Organisation settings");
    expect(statusFor({ usingFallback: true })).toBe("Review required");
    expect(statusFor()).not.toBe("Read only");
  });

  it("uses warning styling only for genuinely invalid or unavailable settings", () => {
    expect(
      buildAdminConfigurationStatusClass({
        isAdminConfigurationLoading: false,
        adminConfigurationError: undefined,
        adminConfiguration: {
          ...ADMIN_CONFIGURATION,
          runtimeOverrideFound: true,
          configuredIsActive: true,
          usingFallback: false
        }
      })
    ).toBe("comparison-status comparison-status-ready");
    expect(
      buildAdminConfigurationStatusClass({
        isAdminConfigurationLoading: false,
        adminConfigurationError: undefined,
        adminConfiguration: {
          ...ADMIN_CONFIGURATION,
          usingFallback: true
        }
      })
    ).toBe("comparison-status comparison-status-warning");
  });

  it("uses retained-detail warnings and suppresses obsolete or non-Production warnings", () => {
    const sandboxWarnings =
      buildAdminConfigurationWarnings(ADMIN_CONFIGURATION);
    const productionWarnings = buildAdminConfigurationWarnings({
      ...ADMIN_CONFIGURATION,
      orgClassification: "Production"
    });

    expect(sandboxWarnings).toEqual([
      "Evidence detail level is set to Everything. It retains full-detail sanitised evidence, has the largest storage footprint, and all scanner families still run."
    ]);
    expect(productionWarnings).toContain(
      "Allow full-detail evidence in Production is enabled. Full-detail retained evidence still requires the explicit Production override."
    );
    expect(productionWarnings.join(" ")).not.toContain("clamped");
    ["Sandbox", "DeveloperEdition", "Unknown", undefined].forEach(
      (orgClassification) => {
        expect(
          buildAdminConfigurationWarnings({
            ...ADMIN_CONFIGURATION,
            orgClassification
          }).join(" ")
        ).not.toContain("Production is enabled");
      }
    );
  });
});
