import { createElement } from "lwc";
import SecurityObservatoryIntegrationSurfaceTab from "c/securityObservatoryIntegrationSurfaceTab";
import getAssetSourcesByTypePage from "@salesforce/apex/SecurityObservatoryController.getAssetSourcesByTypePage";
import getOAuthAssetUsagesPage from "@salesforce/apex/SecurityObservatoryController.getOAuthAssetUsagesPage";
import getMetricDetailsPage from "@salesforce/apex/SecurityObservatoryController.getMetricDetailsPage";

jest.mock(
  "@salesforce/apex/SecurityObservatoryController.getAssetSourcesByTypePage",
  () => ({ default: jest.fn() }),
  { virtual: true }
);
jest.mock(
  "@salesforce/apex/SecurityObservatoryController.getOAuthAssetUsagesPage",
  () => ({ default: jest.fn() }),
  { virtual: true }
);
jest.mock(
  "@salesforce/apex/SecurityObservatoryController.getMetricDetailsPage",
  () => ({ default: jest.fn() }),
  { virtual: true }
);

const flushPromises = () => Promise.resolve().then(() => Promise.resolve());

function createComponent(overrides = {}) {
  const element = createElement(
    "c-security-observatory-integration-surface-tab",
    {
      is: SecurityObservatoryIntegrationSurfaceTab
    }
  );
  Object.assign(element, overrides);
  document.body.appendChild(element);
  return element;
}

async function openApplications(element) {
  const group = element.shadowRoot.querySelector(
    '[data-id="integration-section-connected-apps-oauth"]'
  );
  group.shadowRoot
    .querySelector("c-security-observatory-disclosure-section")
    .shadowRoot.querySelector(".disclosure-toggle")
    .click();
  await flushPromises();
  return group;
}

function installCsvDownloadMocks() {
  const OriginalBlob = Blob;
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;
  const originalClick = HTMLAnchorElement.prototype.click;
  const createObjectURL = jest.fn(() => "blob:req-068");
  global.Blob = class BlobMock {
    constructor(parts) {
      this.parts = parts;
    }
    text() {
      return Promise.resolve(this.parts.join(""));
    }
  };
  URL.createObjectURL = createObjectURL;
  URL.revokeObjectURL = jest.fn();
  HTMLAnchorElement.prototype.click = jest.fn();
  return {
    async content() {
      return createObjectURL.mock.calls[0][0].text();
    },
    restore() {
      global.Blob = OriginalBlob;
      URL.createObjectURL = originalCreateObjectURL;
      URL.revokeObjectURL = originalRevokeObjectURL;
      HTMLAnchorElement.prototype.click = originalClick;
    }
  };
}

describe("c-security-observatory-integration-surface-tab REQ-068", () => {
  it("routes bounded application and OAuth Load More actions to the parent", async () => {
    const element = createComponent({
      selectedScanId: "selected-scan",
      applicationHasMore: true,
      oauthUsageHasMore: true
    });
    const applications = jest.fn();
    const usages = jest.fn();
    element.addEventListener("applicationloadmore", applications);
    element.addEventListener("oauthusageloadmore", usages);
    await flushPromises();
    const group = await openApplications(element);
    group.shadowRoot.querySelector('[data-id="application-load-more"]').click();
    group.shadowRoot.querySelector('[data-id="oauth-usage-load-more"]').click();
    expect(applications).toHaveBeenCalledTimes(1);
    expect(usages).toHaveBeenCalledTimes(1);
  });

  beforeEach(() => {
    getAssetSourcesByTypePage.mockReset();
    getOAuthAssetUsagesPage.mockReset();
    getMetricDetailsPage.mockReset();
    getAssetSourcesByTypePage.mockResolvedValue({ rows: [], hasMore: false });
    getOAuthAssetUsagesPage.mockResolvedValue({ rows: [], hasMore: false });
  });

  afterEach(() => {
    document.body.replaceChildren();
    jest.restoreAllMocks();
  });

  it("removes the limitations wall, stale prose, header actions, and card-only exports while retaining chevrons", async () => {
    const element = createComponent();
    await flushPromises();

    expect(
      element.shadowRoot.querySelector(
        '[data-id="external-connections-evidence-limitations"]'
      )
    ).toBeNull();
    expect(element.shadowRoot.textContent).not.toContain(
      "Shared evidence and export boundary"
    );

    const groups = Array.from(
      element.shadowRoot.querySelectorAll(
        "c-security-observatory-integration-metric-group"
      )
    );
    expect(groups).toHaveLength(3);
    groups.forEach((group) => {
      const disclosure = group.shadowRoot.querySelector(
        "c-security-observatory-disclosure-section"
      );
      const shadow = disclosure.shadowRoot;
      expect(shadow.querySelector(".disclosure-toggle")).not.toBeNull();
      expect(shadow.querySelector('[data-id="disclosure-action"]')).toBeNull();
      expect(
        shadow.querySelector(".disclosure-toggle").textContent
      ).not.toMatch(/Show|Hide/u);
    });
    expect(groups[1].shadowRoot.textContent).not.toContain("Export CSV");
    expect(groups[2].shadowRoot.textContent).not.toContain("Export CSV");
  });

  it.each([
    ["connectedAppsOAuth", "integration-section-connected-apps-oauth"],
    ["credentialsEndpoints", "integration-section-credentials-endpoints"],
    ["sitesExternalAccess", "integration-section-sites-external-access"]
  ])(
    "opens the %s group through the public section API",
    async (sectionKey, dataId) => {
      jest.useFakeTimers();
      try {
        const element = createComponent();
        await flushPromises();

        element.openSection(sectionKey);
        jest.runOnlyPendingTimers();
        await flushPromises();
        jest.runOnlyPendingTimers();
        await flushPromises();

        const group = element.shadowRoot.querySelector(`[data-id="${dataId}"]`);
        expect(
          group.shadowRoot.querySelector(
            "c-security-observatory-disclosure-section"
          ).open
        ).toBe(true);
      } finally {
        jest.useRealTimers();
      }
    }
  );

  it("places two distinctly named table exports immediately before their tables", async () => {
    const element = createComponent({
      connectedAppInventoryRows: [{ id: "app-1", sourceNameDisplay: "App" }],
      connectedAppInventoryColumns: [
        { label: "App", fieldName: "sourceNameDisplay" }
      ],
      assetUsages: [{ id: "usage-1", username: "user@example.test" }],
      usageColumns: [{ label: "User", fieldName: "username" }]
    });
    await flushPromises();
    const group = await openApplications(element);
    const inventoryExport = group.shadowRoot.querySelector(
      '[data-id="connected-app-inventory-export"]'
    );
    const inventoryTable = group.shadowRoot.querySelector(
      '[data-id="connected-apps-inventory-table"]'
    );
    const oauthExport = group.shadowRoot.querySelector(
      '[data-id="oauth-usage-export"]'
    );
    const oauthTable = group.shadowRoot.querySelector(
      '[data-id="oauth-usage-table"]'
    );

    expect(inventoryExport.label).toBe(
      "Export current application inventory CSV"
    );
    expect(oauthExport.label).toBe("Export selected-scan OAuth usage CSV");
    expect(
      inventoryExport.compareDocumentPosition(inventoryTable) &
        Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
    expect(
      oauthExport.compareDocumentPosition(oauthTable) &
        Node.DOCUMENT_POSITION_FOLLOWING
    ).toBeTruthy();
  });

  it("does not render an export when its corresponding table has no rows", async () => {
    const element = createComponent({
      connectedAppInventoryRows: [],
      assetUsages: []
    });
    await flushPromises();
    const group = await openApplications(element);
    expect(
      group.shadowRoot.querySelector(
        '[data-id="connected-app-inventory-export"]'
      )
    ).toBeNull();
    expect(
      group.shadowRoot.querySelector('[data-id="oauth-usage-export"]')
    ).toBeNull();
    expect(
      group.shadowRoot.querySelector(
        '[data-id="connected-apps-inventory-empty"]'
      )
    ).not.toBeNull();
    expect(
      group.shadowRoot.querySelector('[data-id="oauth-usage-empty"]')
    ).not.toBeNull();
  });

  it("exports only current inventory rows with quoting and formula protection", async () => {
    const csv = installCsvDownloadMocks();
    getAssetSourcesByTypePage
      .mockResolvedValueOnce({
        rows: [
          {
            sourceId: "1",
            sourceType: "Connected App",
            sourceRecordName: '=Formula,"App"',
            sourceStatus: "Observed"
          }
        ],
        hasMore: false
      })
      .mockResolvedValueOnce({ rows: [], hasMore: false });
    const element = createComponent({
      connectedAppInventoryRows: [{ id: "visible" }]
    });
    await flushPromises();
    const group = await openApplications(element);
    group.shadowRoot
      .querySelector('[data-id="connected-app-inventory-export"]')
      .click();
    await flushPromises();
    await flushPromises();
    const content = await csv.content();
    expect(content).toContain(`"'=Formula,""App"""`);
    expect(content).toContain('"Current application inventory"');
    expect(content).toContain('"Security Observatory"');
    expect(content).not.toContain('"Selected-scan metric"');
    expect(getOAuthAssetUsagesPage).not.toHaveBeenCalled();
    csv.restore();
  });

  it("keeps Connected App status separate from current-inventory evidence state", async () => {
    const csv = installCsvDownloadMocks();
    getAssetSourcesByTypePage.mockResolvedValueOnce({
      rows: [
        {
          sourceId: "retained-app-1",
          sourceType: "Connected App",
          sourceRecordName: "Active app",
          sourceStatus: "Active"
        },
        {
          sourceId: "retained-app-2",
          sourceType: "Connected App",
          sourceRecordName: "Inactive app",
          sourceStatus: "Inactive"
        },
        {
          sourceId: "retained-oauth-1",
          sourceType: "OAuth Token",
          sourceObjectApiName: "OAuthToken",
          sourceRecordName: "OAuth shell"
        }
      ],
      hasMore: false
    });
    try {
      const element = createComponent({
        connectedAppInventoryRows: [{ id: "visible" }]
      });
      await flushPromises();
      const group = await openApplications(element);
      group.shadowRoot
        .querySelector('[data-id="connected-app-inventory-export"]')
        .click();
      await flushPromises();
      await flushPromises();
      const content = await csv.content();
      const lines = content.split(/\r?\n/u);
      expect(lines.find((line) => line.includes('"Active app"'))).toContain(
        '"Active","Connected App","ConnectedApplication","Not captured","Observed"'
      );
      expect(lines.find((line) => line.includes('"Inactive app"'))).toContain(
        '"Inactive","Connected App","ConnectedApplication","Not captured","Observed"'
      );
      expect(lines.find((line) => line.includes('"OAuth shell"'))).toContain(
        '"App metadata not found","OAuth Token","OAuthToken","Not captured","Limited"'
      );
      expect(content).toContain(
        "Current-state sanitised inventory, not selected-scan evidence."
      );
      expect(content).not.toContain("retained-app-1");
      expect(content).not.toContain("retained-oauth-1");
    } finally {
      csv.restore();
    }
  });

  it("exports only selected-scan OAuth rows and explicitly reports the 5,000-row cap", async () => {
    const csv = installCsvDownloadMocks();
    const rows = Array.from({ length: 5000 }, (_, index) => ({
      id: `usage-${index}`,
      username: index ? "safe@example.test" : "+formula@example.test"
    }));
    getOAuthAssetUsagesPage.mockResolvedValue({
      rows,
      hasMore: true,
      nextCursor: "more"
    });
    const element = createComponent({
      selectedScanId: "scan-safe",
      assetUsages: [{ id: "visible" }]
    });
    const toastHandler = jest.fn();
    element.addEventListener("lightning__showtoast", toastHandler);
    await flushPromises();
    const group = await openApplications(element);
    group.shadowRoot.querySelector('[data-id="oauth-usage-export"]').click();
    await flushPromises();
    await flushPromises();
    const content = await csv.content();
    expect(content).toContain('"Security Observatory"');
    expect(content).toContain('"Capped"');
    expect(content).toContain(
      '"Platform-safe maximum: 5,000 records. Capped at the first 5,000 records; additional retained records may exist."'
    );
    expect(content).toContain(`"'+formula@example.test"`);
    expect(content).not.toContain('"Selected-scan metric"');
    expect(getAssetSourcesByTypePage).not.toHaveBeenCalled();
    expect(toastHandler).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: expect.objectContaining({
          title: "CSV export capped",
          variant: "warning"
        })
      })
    );
    csv.restore();
  });
  it.each(["refresh", "scan change", "disconnect"])(
    "#63 cancels an old export on %s without downloading mixed evidence",
    async (change) => {
      const csv = installCsvDownloadMocks();
      let finish;
      getOAuthAssetUsagesPage.mockReturnValueOnce(
        new Promise((resolve) => {
          finish = resolve;
        })
      );
      const element = createComponent({
        selectedScanId: "old-scan",
        assetUsages: [{ id: "visible" }]
      });
      const toast = jest.fn();
      element.addEventListener("lightning__showtoast", toast);
      await flushPromises();
      const group = await openApplications(element);
      group.shadowRoot.querySelector('[data-id="oauth-usage-export"]').click();
      await flushPromises();
      if (change === "refresh") element.refreshData();
      if (change === "scan change") element.selectedScanId = "new-scan";
      if (change === "disconnect") element.remove();
      finish({
        rows: [{ id: "old-row", username: "old@example.test" }],
        hasMore: true,
        nextCursor: "old-cursor"
      });
      await flushPromises();
      await flushPromises();
      await flushPromises();
      expect(getOAuthAssetUsagesPage).toHaveBeenCalledTimes(1);
      expect(URL.createObjectURL).not.toHaveBeenCalled();
      expect(toast).toHaveBeenCalledWith(
        expect.objectContaining({
          detail: expect.objectContaining({ title: "Unable to export CSV" })
        })
      );
      csv.restore();
    }
  );
});
