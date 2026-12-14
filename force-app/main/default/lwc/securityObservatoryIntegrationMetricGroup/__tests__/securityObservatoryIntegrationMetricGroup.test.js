import { createElement } from "lwc";
import SecurityObservatoryIntegrationMetricGroup from "c/securityObservatoryIntegrationMetricGroup";

const flushPromises = () => Promise.resolve().then(() => Promise.resolve());

function createComponent(overrides = {}) {
  const element = createElement(
    "c-security-observatory-integration-metric-group",
    {
      is: SecurityObservatoryIntegrationMetricGroup
    }
  );

  Object.assign(element, {
    sectionKey: "connectedAppsOAuth",
    sectionLabel: "Applications & OAuth",
    countLabel: "2 metrics",
    contentDataId: "connected-apps-oauth-content",
    metricsDataId: "connected-apps-oauth-metrics",
    description: "Selected-scan application and OAuth metrics.",
    metricSections: [
      {
        key: "connectedAppsOAuth-connectedapp",
        name: "Connected Apps",
        metrics: [
          {
            metricKey: "connected_apps.total_count",
            metricLabel: "Connected Apps",
            displayValue: "12",
            cssClass: "metric metric-low metric-selectable",
            canSelect: true,
            isNotSelectable: false,
            hasFooterDisplay: false,
            evidenceState: "observed"
          }
        ]
      },
      {
        key: "connectedAppsOAuth-oauth",
        name: "OAuth",
        metrics: [
          {
            metricKey: "oauth.active_token_count",
            metricLabel: "Retained OAuth grant records requiring review",
            displayValue: "7",
            cssClass: "metric metric-medium",
            canSelect: false,
            isNotSelectable: true,
            hasFooterDisplay: true,
            evidenceState: "observed",
            showAggregateOnlyMessage: true,
            aggregateOnlyMessage:
              "Aggregate count only â€” grant-level detail is not retained."
          }
        ]
      }
    ],
    ...overrides
  });

  document.body.appendChild(element);
  return element;
}

function getDisclosure(element) {
  return element.shadowRoot.querySelector(
    "c-security-observatory-disclosure-section"
  );
}

async function openFamily(element) {
  const disclosure = getDisclosure(element);
  disclosure.shadowRoot.querySelector(".disclosure-toggle").click();
  await flushPromises();
  return disclosure;
}

describe("c-security-observatory-integration-metric-group", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("uses a chevron-only expansion level without a section export", async () => {
    const element = createComponent();
    const metricSelectHandler = jest.fn();
    element.addEventListener("metricselect", metricSelectHandler);
    await flushPromises();

    const disclosure = getDisclosure(element);
    const toggle = disclosure.shadowRoot.querySelector(".disclosure-toggle");
    expect(toggle).not.toBeNull();
    expect(toggle.textContent).not.toMatch(/Show|Hide/u);
    expect(
      disclosure.shadowRoot.querySelector('[data-id="disclosure-action"]')
    ).toBeNull();

    await openFamily(element);
    const metricButton = element.shadowRoot.querySelector(
      'button[data-metric-key="connected_apps.total_count"]'
    );
    expect(metricButton).not.toBeNull();
    expect(metricButton.tagName).toBe("BUTTON");
    expect(metricButton.classList.contains("metric-button")).toBe(true);
    expect(metricButton.disabled).toBe(false);
    metricButton.click();
    expect(metricSelectHandler).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: { metricKey: "connected_apps.total_count" }
      })
    );
  });

  it("keeps all three positive unpinned endpoint metrics static even when marked selectable", async () => {
    const staticKeys = [
      "external_endpoints.hard_coded_apex_endpoint_count",
      "external_endpoints.non_named_credential_endpoint_count",
      "external_endpoints.http_endpoint_count"
    ];
    const provenKey = "external_endpoints.remote_site_settings_count";
    const element = createComponent({
      metricSections: [
        {
          key: "endpoints",
          metrics: [...staticKeys, provenKey].map((metricKey, index) => ({
            metricKey,
            metricLabel: metricKey,
            displayValue: String(index + 1),
            cssClass: "metric metric-selectable",
            canSelect: true,
            isNotSelectable: false
          }))
        }
      ]
    });
    const metricSelectHandler = jest.fn();
    element.addEventListener("metricselect", metricSelectHandler);
    await flushPromises();
    await openFamily(element);

    staticKeys.forEach((metricKey, index) => {
      const card = element.shadowRoot.querySelector(
        `div[data-metric-key="${metricKey}"]`
      );
      expect(card).not.toBeNull();
      expect(card.textContent).toContain(String(index + 1));
      expect(card.closest("article").classList).not.toContain(
        "metric-selectable"
      );
      expect(card.querySelector('[icon-name="utility:chevronright"]')).toBeNull();
      expect(
        element.shadowRoot.querySelector(`button[data-metric-key="${metricKey}"]`)
      ).toBeNull();
      card.click();
    });
    expect(metricSelectHandler).not.toHaveBeenCalled();
    expect(
      element.shadowRoot.querySelector(`button[data-metric-key="${provenKey}"]`)
    ).not.toBeNull();
  });

  it.each([
    ["partial", "Partial"],
    ["limited", "Limited"],
    ["not_returned", "Not assessed"],
    ["scanner_error", "Error"]
  ])("shows a local warning for %s evidence", async (evidenceState, label) => {
    const element = createComponent({
      metricSections: [
        {
          key: "section",
          metrics: [
            {
              metricKey: `metric.${evidenceState}`,
              metricLabel: "Evidence metric",
              displayValue: "Not captured",
              evidenceState,
              cssClass: "metric",
              canSelect: false,
              hasFooterDisplay: true
            }
          ]
        }
      ]
    });
    await flushPromises();
    await openFamily(element);

    const warning = element.shadowRoot.querySelector(
      '[data-id="section-evidence-warning"]'
    );

    expect(warning).not.toBeNull();
    expect(warning.textContent).toContain(label);
    expect(warning.textContent).toContain("\u2014");
    expect(warning.textContent).not.toMatch(/\u00e2\u20ac|\u00c3\u00a2/u);
  });

  it.each(["observed", "zero_observed", "complete"])(
    "does not show a local warning for %s evidence",
    async (evidenceState) => {
      const element = createComponent({
        metricSections: [
          {
            key: "section",
            metrics: [
              {
                metricKey: `metric.${evidenceState}`,
                metricLabel: "Evidence metric",
                displayValue: "0",
                evidenceState,
                cssClass: "metric",
                canSelect: false,
                hasFooterDisplay: true
              }
            ]
          }
        ]
      });
      await flushPromises();
      await openFamily(element);

      expect(
        element.shadowRoot.querySelector('[data-id="section-evidence-warning"]')
      ).toBeNull();
    }
  );

  it("keeps successful observed and zero source-visibility provenance free of warnings", async () => {
    const element = createComponent({
      metricSections: [
        {
          key: "limited",
          metrics: [
            {
              metricKey: "metric.observed-limited",
              metricLabel: "Observed metric",
              displayValue: "4",
              evidenceState: "observed",
              safeReasonCode: "source_visibility_limited",
              evidenceStateLabel: null,
              evidenceStateTitle: null,
              evidenceIconName: null,
              showEvidenceIcon: false,
              cssClass: "metric metric-selectable metric-state-normal",
              canSelect: true,
              isNotSelectable: false
            },
            {
              metricKey: "metric.zero-limited",
              metricLabel: "Zero metric",
              displayValue: "0",
              evidenceState: "zero_observed",
              safeReasonCode: "source_visibility_limited",
              evidenceStateLabel: null,
              evidenceStateTitle: null,
              evidenceIconName: null,
              showEvidenceIcon: false,
              cssClass: "metric metric-state-normal",
              canSelect: false,
              isNotSelectable: true
            }
          ]
        }
      ]
    });
    await flushPromises();
    await openFamily(element);

    const warnings = element.shadowRoot.querySelectorAll(
      '[data-id="section-evidence-warning"]'
    );
    expect(warnings).toHaveLength(0);
    expect(element.shadowRoot.textContent).not.toContain("Limited");

    const clickableCard = element.shadowRoot.querySelector(
      '[data-metric-key="metric.observed-limited"]'
    );
    const clickableIcons = [
      ...clickableCard.querySelectorAll("lightning-icon")
    ];
    expect(clickableCard.tagName).toBe("BUTTON");
    expect(
      clickableIcons.some((icon) => icon.iconName === "utility:warning")
    ).toBe(false);
    expect(clickableCard.closest("article").className).toContain(
      "metric-state-normal"
    );
    expect(clickableCard.closest("article").className).not.toContain(
      "metric-state-limited"
    );
    expect(
      clickableIcons.some((icon) => icon.iconName === "utility:chevronright")
    ).toBe(true);

    const staticCard = element.shadowRoot.querySelector(
      '[data-metric-key="metric.zero-limited"]'
    );
    const staticIcons = [...staticCard.querySelectorAll("lightning-icon")];
    expect(staticCard.tagName).toBe("DIV");
    expect(staticCard.getAttribute("tabindex")).toBeNull();
    expect(
      staticIcons.some((icon) => icon.iconName === "utility:warning")
    ).toBe(false);
    expect(staticCard.closest("article").className).toContain(
      "metric-state-normal"
    );
    expect(staticCard.closest("article").className).not.toContain(
      "metric-state-limited"
    );
    expect(
      staticIcons.some((icon) => icon.iconName === "utility:chevronright")
    ).toBe(false);
  });

  it("keeps scanner-error source-visibility evidence visibly unavailable", async () => {
    const element = createComponent({
      metricSections: [
        {
          key: "failure",
          metrics: [
            {
              metricKey: "metric.scanner-error",
              metricLabel: "Failed source",
              evidenceState: "scanner_error",
              safeReasonCode: "source_visibility_limited",
              evidenceIconName: "utility:error",
              showEvidenceIcon: true,
              cssClass: "metric metric-state-unavailable",
              canSelect: false
            }
          ]
        }
      ]
    });
    await flushPromises();
    await openFamily(element);
    const warning = element.shadowRoot.querySelector(
      '[data-id="section-evidence-warning"]'
    );
    expect(warning.textContent).toContain("Error");
    expect(warning.textContent).toContain("unavailable");
    expect(warning.textContent).toContain("\u2014");
    expect(warning.textContent).not.toMatch(/\u00e2\u20ac|\u00c3\u00a2/u);
    const card = element.shadowRoot.querySelector(
      '[data-metric-key="metric.scanner-error"]'
    );
    expect(card.closest("article").className).toContain(
      "metric-state-unavailable"
    );
    expect(
      [...card.querySelectorAll("lightning-icon")].some(
        (icon) => icon.iconName === "utility:error"
      )
    ).toBe(true);
  });

  it("treats mixed assessed and not-assessed evidence as Partial", async () => {
    const element = createComponent({
      metricSections: [
        {
          key: "mixed",
          metrics: [
            {
              metricKey: "metric.observed",
              metricLabel: "Observed metric",
              evidenceState: "observed"
            },
            {
              metricKey: "metric.not-assessed",
              metricLabel: "Not assessed metric",
              evidenceStateLabel: "Not assessed"
            }
          ]
        }
      ]
    });
    await flushPromises();
    await openFamily(element);

    const warning = element.shadowRoot.querySelector(
      '[data-id="section-evidence-warning"]'
    );
    expect(warning.textContent).toContain("Partial");
    expect(warning.textContent).toContain("were not assessed");
  });

  it("renders distinct current-inventory units and safe row actions", async () => {
    const element = createComponent({
      showConnectedAppInventory: true,
      connectedAppInventoryRows: [
        {
          id: "source-1",
          securityAssetId: "asset-1",
          sourceNameDisplay: "Example Connected App",
          sourceTypeDisplay: "Connected App",
          sourceStatusDisplay: "Observed",
          lastSeenDisplay: "20 May 2026, 10:00"
        }
      ],
      connectedAppInventoryColumns: [
        { label: "App / Name", fieldName: "sourceNameDisplay", type: "text" },
        { label: "Evidence", type: "button" }
      ],
      connectedAppInventoryCount: 1,
      observedConnectedAppMetadataCount: 1,
      currentInventoryTimestamp: "20 May 2026, 10:00"
    });
    const rowActionHandler = jest.fn();
    element.addEventListener(
      "connectedappinventoryrowaction",
      rowActionHandler
    );
    await flushPromises();
    await openFamily(element);

    const inventorySection = element.shadowRoot.querySelector(
      '[data-id="connected-apps-inventory-subsection"]'
    );
    const inventoryTable = element.shadowRoot.querySelector(
      '[data-id="connected-apps-inventory-table"]'
    );
    const inventoryText = inventorySection.textContent.replace(/\s+/g, " ");

    expect(inventoryText).toContain("Current application inventory");
    expect(inventoryText).toContain(
      "Current sanitised inventory; not selected-scan evidence."
    );
    expect(inventoryText).toContain("1 metadata row");
    expect(inventoryText).toContain("1 inventory row");
    expect(inventoryText).toContain("Observed: 20 May 2026, 10:00");
    expect(inventoryText).toContain("Inventory");
    expect(
      element.shadowRoot.querySelector(
        '[data-id="connected-apps-inventory-export"]'
      )
    ).toBeNull();
    expect(inventoryTable.rows).toHaveLength(1);

    inventoryTable.dispatchEvent(
      new CustomEvent("rowaction", {
        detail: {
          action: { name: "open_connected_app_evidence_passport" },
          row: inventoryTable.rows[0]
        }
      })
    );
    expect(rowActionHandler).toHaveBeenCalledTimes(1);
  });

  it("blocks disabled inventory actions and preserves safe empty states", async () => {
    const element = createComponent({
      metricSections: [],
      showConnectedAppInventory: true,
      connectedAppInventoryRows: [
        {
          id: "source-1",
          securityAssetId: null,
          isGovernanceContextActionDisabled: true,
          isEvidencePassportActionDisabled: true
        }
      ],
      connectedAppInventoryColumns: [
        { label: "App / Name", fieldName: "sourceNameDisplay", type: "text" }
      ],
      showAssetUsage: true,
      assetUsages: [],
      usageCount: 0,
      assetUsageEmptyStateMessage:
        "No retained evidence â€” no OAuth Usage rows were retained for the selected scan."
    });
    const rowActionHandler = jest.fn();
    element.addEventListener(
      "connectedappinventoryrowaction",
      rowActionHandler
    );
    await flushPromises();
    await openFamily(element);

    const inventoryTable = element.shadowRoot.querySelector(
      '[data-id="connected-apps-inventory-table"]'
    );
    inventoryTable.dispatchEvent(
      new CustomEvent("rowaction", {
        detail: {
          action: { name: "open_asset" },
          row: inventoryTable.rows[0]
        }
      })
    );
    inventoryTable.dispatchEvent(
      new CustomEvent("rowaction", {
        detail: {
          action: { name: "open_connected_app_evidence_passport" },
          row: inventoryTable.rows[0]
        }
      })
    );

    expect(rowActionHandler).not.toHaveBeenCalled();
    expect(
      element.shadowRoot.querySelector('[data-id="oauth-usage-empty"]')
        .textContent
    ).toContain(
      "No retained evidence â€” no OAuth Usage rows were retained for the selected scan."
    );
  });

  it("opens and focuses the inventory subsection through the public API", async () => {
    const element = createComponent({
      showConnectedAppInventory: true,
      connectedAppInventoryRows: [{ id: "source-1" }],
      connectedAppInventoryColumns: [
        { label: "App / Name", fieldName: "sourceNameDisplay", type: "text" }
      ]
    });
    await flushPromises();

    element.openConnectedAppInventory();
    await flushPromises();

    expect(getDisclosure(element).open).toBe(true);
    expect(
      element.shadowRoot.querySelector(
        '[data-id="connected-apps-inventory-subsection"]'
      )
    ).not.toBeNull();
  });

  it("opens the metric group through the public section API", async () => {
    const element = createComponent();
    await flushPromises();

    element.openSection();
    await flushPromises();

    expect(getDisclosure(element).open).toBe(true);
    expect(
      element.shadowRoot.querySelector(
        '[data-section-focus-id="integration-metric-group-content"]'
      )
    ).not.toBeNull();
  });

  it("renders assessed zero as an unmarked static numeric zero", async () => {
    const element = createComponent({
      metricSections: [
        {
          key: "sitesExternalAccess-sites",
          metrics: [
            {
              metricKey: "site.total_count",
              metricLabel: "Sites",
              displayValue: "0",
              cssClass: "metric metric-none",
              canSelect: false,
              isNotSelectable: true,
              hasFooterDisplay: true,
              hasEvidenceStateBadge: true,
              evidenceState: "zero_observed",
              evidenceStateLabel: "Zero observed",
              evidenceStateTitle: "Explicit zero",
              evidenceStateClass: "metric-evidence-state-zero-observed",
              evidenceStateDataId: "metric-evidence-state-sitetotalcount"
            }
          ]
        }
      ]
    });
    await flushPromises();
    await openFamily(element);

    const card = element.shadowRoot.querySelector(
      '[data-metric-key="site.total_count"]'
    );
    expect(card.textContent).toContain("0");
    expect(card.textContent).not.toContain("None found");
    expect(card.textContent).not.toContain("Zero observed");
    expect(card.tagName).toBe("DIV");
    expect(card.getAttribute("tabindex")).toBeNull();
    expect(card.classList.contains("metric-button")).toBe(false);
    expect(card.querySelector(".metric-state-icon")).toBeNull();
    expect(
      element.shadowRoot.querySelector('[data-id="section-evidence-warning"]')
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        'button[data-metric-key="site.total_count"]'
      )
    ).toBeNull();
  });

  it("renders unavailable evidence honestly and uses retained count overrides", async () => {
    const element = createComponent({
      showConnectedAppInventory: true,
      connectedAppInventoryRows: [{ id: "source-1" }],
      connectedAppInventoryCount: 2,
      observedConnectedAppMetadataCount: "invalid",
      showAssetUsage: true,
      assetUsages: [{ id: "usage-1" }],
      usageCount: 3,
      metricSections: [
        {
          key: "unavailable",
          metrics: [
            {
              metricKey: "metric.unavailable",
              metricLabel: "Unavailable metric",
              displayValue: "Not captured",
              evidenceState: "unavailable",
              hasFooterDisplay: true,
              hasEvidenceStateBadge: true
            }
          ]
        }
      ]
    });
    await flushPromises();
    await openFamily(element);

    const groupText = element.shadowRoot.textContent.replace(/\s+/g, " ");
    expect(groupText).toContain(
      "Unavailable — the source query was unavailable."
    );
    expect(groupText).toContain("2 inventory rows");
    expect(groupText).toContain("3 loaded retained OAuth rows");
    expect(groupText).toContain("0 metadata rows");
  });

  it("labels mixed OAuth evidence without treating historical summaries as individual authorisations", async () => {
    const element = createComponent({
      metricSections: [],
      showAssetUsage: true,
      usageCount: 2,
      oauthAuthorizationObservedCount: 4,
      oauthUsageRetainedCount: 2,
      hasLegacyOauthUsageSummaryRows: true,
      assetUsages: [
        { id: "summary-1", oauthEvidenceType: "summary" },
        { id: "summary-2", oauthEvidenceType: "summary" }
      ],
      usageColumns: [
        { label: "Evidence type", fieldName: "oauthEvidenceTypeDisplay" }
      ]
    });
    await flushPromises();
    await openFamily(element);

    const text = element.shadowRoot.textContent.replace(/\s+/gu, " ");
    const table = element.shadowRoot.querySelector(
      '[data-id="oauth-usage-table"]'
    );

    expect(text).toContain(
      "Rows labelled Observed authorisation are individual observed authorisations."
    );
    expect(text).toContain(
      "Rows labelled OAuth usage summary are historical summaries, not individual authorisations."
    );
    expect(text).toContain("2 loaded retained OAuth rows");
    expect(text).not.toContain("2 of 4 authorisations retained");
    expect(table.rows).toHaveLength(2);
    expect(
      table.rows.filter((row) => row.oauthEvidenceType === "authorisation")
    ).toHaveLength(0);
    expect(
      table.rows.filter((row) => row.oauthEvidenceType === "summary")
    ).toHaveLength(2);
  });

  it("shows authoritative OAuth retention counts when every loaded row is an authorisation", async () => {
    const element = createComponent({
      metricSections: [],
      showAssetUsage: true,
      usageCount: 2,
      oauthAuthorizationObservedCount: 17,
      oauthUsageRetainedCount: 7,
      assetUsages: [
        { id: "authorisation-1", oauthEvidenceType: "authorisation" },
        { id: "authorisation-2", oauthEvidenceType: "authorisation" }
      ]
    });
    await flushPromises();
    await openFamily(element);

    expect(element.shadowRoot.textContent.replace(/\s+/gu, " ")).toContain(
      "7 of 17 authorisations retained; 2 loaded."
    );
  });

  it("explains complete default-level authorisation retention", async () => {
    const element = createComponent({
      showAssetUsage: true,
      effectiveEvidenceLevel: "TopIssues",
      oauthAuthorizationObservedCount: 5,
      oauthUsageRetainedCount: 5,
      usageCount: 5,
      assetUsages: Array.from({ length: 5 }, (_, index) => ({
        id: `authorisation-${index}`,
        oauthEvidenceType: "authorisation"
      }))
    });
    await flushPromises();
    await openFamily(element);
    expect(element.shadowRoot.textContent.replace(/\s+/gu, " ")).toContain(
      "5 of 5 authorisations retained; 5 loaded."
    );
  });

  it("names the TopIssues policy depth without a capacity warning", async () => {
    const element = createComponent({
      showAssetUsage: true,
      effectiveEvidenceLevel: "TopIssues",
      oauthAuthorizationObservedCount: 30,
      oauthUsageRetainedCount: 25,
      usageCount: 25,
      assetUsages: Array.from({ length: 25 }, (_, index) => ({
        id: `authorisation-${index}`,
        oauthEvidenceType: "authorisation"
      }))
    });
    await flushPromises();
    await openFamily(element);
    const text = element.shadowRoot.textContent.replace(/\s+/gu, " ");
    expect(text).toContain(
      "25 of 30 authorisations retained by evidence-level policy; 25 loaded."
    );
    expect(text).not.toContain("capacity_truncated");
  });

  it("keeps legacy positive TopIssues aggregates explicitly aggregate only", async () => {
    const element = createComponent({
      showAssetUsage: true,
      effectiveEvidenceLevel: "TopIssues",
      oauthAuthorizationObservedCount: 5,
      oauthUsageRetainedCount: 0,
      usageCount: 0,
      assetUsages: []
    });
    await flushPromises();
    await openFamily(element);
    expect(element.shadowRoot.textContent.replace(/\s+/gu, " ")).toContain(
      "Aggregate only — no authorisation rows were retained for this scan."
    );
  });
});
