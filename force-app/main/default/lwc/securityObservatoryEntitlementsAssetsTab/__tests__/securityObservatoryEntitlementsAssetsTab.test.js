import { createElement } from "lwc";
import getMetricDetailsPage from "@salesforce/apex/SecurityObservatoryController.getMetricDetailsPage";
import getRetainedLicenceAssignmentsPage from "@salesforce/apex/SecurityObservatoryController.getRetainedLicenceAssignmentsPage";
import SecurityObservatoryEntitlementsAssetsTab from "c/securityObservatoryEntitlementsAssetsTab";

jest.mock(
  "@salesforce/apex/SecurityObservatoryController.getMetricDetailsPage",
  () => ({ default: jest.fn() }),
  { virtual: true }
);

jest.mock(
  "@salesforce/apex/SecurityObservatoryController.getRetainedLicenceAssignmentsPage",
  () => ({ default: jest.fn() }),
  { virtual: true }
);

const METRIC_KEYS = {
  package: "package_licences.tracked_count",
  permissionSet: "permission_set_licences.total_count",
  salesforce: "salesforce_user_licences.total_count"
};

function isoDateFromToday(dayOffset) {
  const date = new Date();
  date.setUTCDate(date.getUTCDate() + dayOffset);
  return date.toISOString().slice(0, 10);
}

function detailRow({
  id,
  name,
  sourceObjectApiName,
  summary,
  available,
  expiry = "No expiry exposed",
  riskLevel = "Info",
  status = "Active",
  holdingId,
  assignmentCaptureStatus = "Complete",
  assignmentExpectedCount = 1,
  assignmentCapturedCount = 1,
  assignmentLegacy = false
}) {
  return {
    detailId: id,
    subjectName: name,
    sourceRecordName: name,
    sourceObjectApiName,
    sourceRecordId:
      holdingId ||
      {
        UserLicense: "100000000000001AAA",
        PermissionSetLicense: "0PL000000000001AAA",
        PackageLicense: "050000000000001AAA"
      }[sourceObjectApiName],
    application: summary,
    countValue: available,
    platform: expiry,
    riskLevel,
    status,
    assignmentCaptureStatus,
    assignmentExpectedCount,
    assignmentCapturedCount,
    assignmentLegacy
  };
}

function holdingFixture() {
  return {
    [METRIC_KEYS.salesforce]: [
      detailRow({
        id: "detail-user-available",
        name: "Salesforce",
        sourceObjectApiName: "UserLicense",
        summary: "Total 10 | Used 0 | Available 10",
        available: 10
      })
    ],
    [METRIC_KEYS.permissionSet]: [
      detailRow({
        id: "detail-psl-full",
        name: "Analytics PSL",
        sourceObjectApiName: "PermissionSetLicense",
        summary: "Total 30 | Assignments 30 | Available 0",
        available: 0,
        riskLevel: "High"
      })
    ],
    [METRIC_KEYS.package]: [
      detailRow({
        id: "detail-package-over",
        name: "Package Over",
        sourceObjectApiName: "PackageLicense",
        summary: "Allowed 5 | Used 7 | Available -2",
        available: -2,
        expiry: "2020-01-01",
        riskLevel: "High"
      }),
      detailRow({
        id: "detail-package-missing",
        name: "Package Missing",
        sourceObjectApiName: "PackageLicense",
        summary: "Allowed Not exposed | Used 2 | Available Not exposed",
        available: null
      }),
      detailRow({
        id: "detail-package-unlimited",
        name: "Package Unlimited",
        sourceObjectApiName: "PackageLicense",
        summary: "Allowed Unlimited | Used 1 | Available Unlimited",
        available: null,
        expiry: isoDateFromToday(90)
      })
    ]
  };
}

function installHoldingPages(
  rowsByMetric = holdingFixture(),
  effectiveEvidenceLevel = "Everything"
) {
  getMetricDetailsPage.mockImplementation(({ metricKey, cursor }) => {
    const rows = rowsByMetric[metricKey] || [];
    return Promise.resolve({
      rows: cursor ? [] : rows,
      hasMore: false,
      nextCursor: null,
      availabilityState: "available",
      unavailableReason: null,
      effectiveEvidenceLevel
    });
  });
}

function defaultAssets() {
  return [
    {
      id: "asset-package-over",
      assetId: "asset-package-over",
      assetKey: "PackageLicense:pkg-over",
      name: "Package Over",
      assetType: "Managed Package",
      assetStatus: "Healthy",
      riskLevel: "Healthy",
      payType: "Paid",
      vendor: "Example",
      licenceSummary: "7 / 5"
    },
    {
      id: "asset-connected-app",
      assetId: "asset-connected-app",
      assetKey: "ConnectedApplication:app",
      name: "Connected App Raw Source",
      assetType: "Connected App",
      assetStatus: "Active"
    }
  ];
}

function defaultSources() {
  return [
    {
      id: "source-package-over",
      securityAssetId: "asset-package-over",
      securityAssetName: "Package Over",
      sourceRecordName: "Package Over",
      sourceNameDisplay: "Package Over",
      sourceTypeDisplay: "Package licence",
      sourceStatusDisplay: "Healthy",
      sourceObjectApiName: "PackageLicense",
      sourceOrgDisplay: "Current org"
    },
    {
      id: "source-connected-app",
      securityAssetId: "asset-connected-app",
      securityAssetName: "Connected App Raw Source",
      sourceRecordName: "Connected App Raw Source",
      sourceNameDisplay: "Connected App Raw Source",
      sourceTypeDisplay: "Connected App",
      sourceStatusDisplay: "Active",
      sourceObjectApiName: "ConnectedApplication",
      sourceOrgDisplay: "Current org"
    }
  ];
}

function createComponent(overrides = {}) {
  const { startClosed = false, ...publicOverrides } = overrides;
  const element = createElement(
    "c-security-observatory-entitlements-assets-tab",
    {
      is: SecurityObservatoryEntitlementsAssetsTab
    }
  );

  Object.assign(element, {
    selectedScanId: "a01000000000001AAA",
    selectedScanReference: "Scan SCAN-000042",
    selectedScanTimestamp: "20 July 2026, 14:35",
    assets: defaultAssets(),
    assetColumns: [
      { label: "Asset", fieldName: "name" },
      { label: "Status", fieldName: "assetStatus" }
    ],
    assetLoadState: "available",
    assetSources: defaultSources(),
    assetSourceColumns: [
      { label: "Source", fieldName: "sourceNameDisplay" },
      { label: "Status", fieldName: "sourceStatusDisplay" }
    ],
    assetSourceLoadState: "available",
    ...publicOverrides
  });

  document.body.appendChild(element);
  if (!startClosed) {
    element.openSection("licenceCapacity");
  }
  return element;
}

async function settle() {
  for (let index = 0; index < 10; index += 1) {
    // Resolve nested Apex paging and render microtasks.
    // eslint-disable-next-line no-await-in-loop
    await Promise.resolve();
  }
}

function deferredPromise() {
  let resolve;
  let reject;
  const promise = new Promise((resolvePromise, rejectPromise) => {
    resolve = resolvePromise;
    reject = rejectPromise;
  });
  return { promise, resolve, reject };
}

function disclosure(element, dataId) {
  return element.shadowRoot.querySelector(`[data-id="${dataId}"]`);
}

async function openDisclosure(element, dataId) {
  const section = disclosure(element, dataId);

  if (!section.open) {
    section.shadowRoot.querySelector("button").click();
    await settle();
  }
}

function changeValue(control, value) {
  Object.defineProperty(control, "value", {
    configurable: true,
    writable: true,
    value
  });
  control.dispatchEvent(new CustomEvent("change"));
}

function installCsvDownloadMocks() {
  const OriginalBlob = Blob;
  const originalCreateObjectURL = URL.createObjectURL;
  const originalRevokeObjectURL = URL.revokeObjectURL;
  const originalClick = HTMLAnchorElement.prototype.click;
  const downloads = [];
  const createObjectURL = jest.fn(
    () => `blob:req-068-${createObjectURL.mock.calls.length}`
  );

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
  HTMLAnchorElement.prototype.click = jest.fn(function click() {
    downloads.push(this.download);
  });

  return {
    downloads,
    async content(index = 0) {
      return createObjectURL.mock.calls[index][0].text();
    },
    restore() {
      global.Blob = OriginalBlob;
      URL.createObjectURL = originalCreateObjectURL;
      URL.revokeObjectURL = originalRevokeObjectURL;
      HTMLAnchorElement.prototype.click = originalClick;
    }
  };
}

function summaryCards(element) {
  return Array.from(element.shadowRoot.querySelectorAll(".summary-card"));
}

describe("c-security-observatory-entitlements-assets-tab", () => {
  beforeEach(() => {
    jest.clearAllMocks();
    installHoldingPages();
    getRetainedLicenceAssignmentsPage.mockResolvedValue({
      rows: [],
      hasMore: false,
      nextCursor: null,
      returnedCount: 0,
      totalCount: 0,
      captureStatus: "Not captured",
      expectedCount: null,
      capturedCount: 0,
      legacy: true,
      message:
        "Unavailable - assignment identities were not retained for this scan"
    });
  });

  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("starts all disclosures closed while preserving summaries and explicit opening", async () => {
    const element = createComponent({ startClosed: true });
    await settle();

    expect(summaryCards(element)).toHaveLength(4);
    [
      "entitlements-section-licence-capacity",
      "entitlements-section-asset-register",
      "entitlements-section-linked-salesforce-records"
    ].forEach((dataId) => expect(disclosure(element, dataId).open).toBe(false));
    expect(
      element.shadowRoot.querySelector(
        '[data-id="licences-entitlements-content"]'
      )
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector('[data-id="asset-register-content"]')
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="linked-salesforce-records-content"]'
      )
    ).toBeNull();

    element.openSection("licenceCapacity");
    await settle();
    expect(
      disclosure(element, "entitlements-section-licence-capacity").open
    ).toBe(true);
    expect(
      element.shadowRoot.querySelector(
        '[data-id="licences-entitlements-content"]'
      )
    ).not.toBeNull();
  });

  it("removes all three repeated Evidence and limitations controls without adding header exports", async () => {
    const element = createComponent();
    await settle();

    const sections = Array.from(
      element.shadowRoot.querySelectorAll(
        "c-security-observatory-disclosure-section"
      )
    );

    expect(sections).toHaveLength(3);
    sections.forEach((section) => {
      expect(section.helpText).toBeUndefined();
      expect(
        section.shadowRoot.querySelector('[data-id="disclosure-help"]')
      ).toBeNull();
      expect(
        section.shadowRoot.querySelector('[data-id="disclosure-action"]')
      ).toBeNull();
    });
    expect(element.shadowRoot.textContent).not.toContain(
      "Evidence and limitations"
    );
  });

  it("places one distinctly named export immediately before each populated table surface", async () => {
    const element = createComponent();
    await settle();
    await openDisclosure(element, "entitlements-section-asset-register");
    await openDisclosure(
      element,
      "entitlements-section-linked-salesforce-records"
    );

    const placements = [
      {
        button: element.shadowRoot.querySelector(
          '[data-id="licence-holdings-export"]'
        ),
        label: "Export licence holdings CSV",
        table: element.shadowRoot.querySelector(".holding-group")
      },
      {
        button: element.shadowRoot.querySelector(
          '[data-id="asset-register-export"]'
        ),
        label: "Export asset register CSV",
        table: element.shadowRoot.querySelector('[data-id="assets-table"]')
      },
      {
        button: element.shadowRoot.querySelector(
          '[data-id="linked-salesforce-records-export"]'
        ),
        label: "Export linked Salesforce records CSV",
        table: element.shadowRoot.querySelector(
          '[data-id="asset-sources-table"]'
        )
      }
    ];

    placements.forEach(({ button, label, table }) => {
      expect(button).not.toBeNull();
      expect(button.label).toBe(label);
      expect(
        button.compareDocumentPosition(table) & Node.DOCUMENT_POSITION_FOLLOWING
      ).toBeTruthy();
    });
  });

  it("hides each export when current filters leave its table without rows", async () => {
    const element = createComponent();
    await settle();
    await openDisclosure(element, "entitlements-section-asset-register");
    await openDisclosure(
      element,
      "entitlements-section-linked-salesforce-records"
    );

    changeValue(
      element.shadowRoot.querySelector('[data-id="holding-search"]'),
      "no matching holding"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-search"]'),
      "no matching asset"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-source-search"]'),
      "no matching source"
    );
    await settle();

    expect(
      element.shadowRoot.querySelector('[data-id="licence-holdings-export"]')
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector('[data-id="asset-register-export"]')
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector(
        '[data-id="linked-salesforce-records-export"]'
      )
    ).toBeNull();
  });

  it("exports exactly the visible rows with safe filenames and no assignment query", async () => {
    const csv = installCsvDownloadMocks();

    try {
      const element = createComponent();
      await settle();
      await openDisclosure(element, "entitlements-section-asset-register");
      await openDisclosure(
        element,
        "entitlements-section-linked-salesforce-records"
      );
      const metricDetailCallsBeforeExport =
        getMetricDetailsPage.mock.calls.length;

      element.shadowRoot
        .querySelector('[data-id="licence-holdings-export"]')
        .click();
      element.shadowRoot
        .querySelector('[data-id="asset-register-export"]')
        .click();
      element.shadowRoot
        .querySelector('[data-id="linked-salesforce-records-export"]')
        .click();
      await settle();

      const holdingsCsv = await csv.content(0);
      const assetsCsv = await csv.content(1);
      const sourcesCsv = await csv.content(2);

      expect(holdingsCsv.split("\r\n")).toHaveLength(4);
      expect(holdingsCsv).toContain('"Analytics PSL"');
      expect(holdingsCsv).toContain('"Package Over"');
      expect(holdingsCsv).toContain('"Package Missing"');
      expect(holdingsCsv).not.toContain('"Salesforce"');
      expect(holdingsCsv).not.toContain('"Package Unlimited"');
      expect(holdingsCsv).not.toContain("050000000000001AAA");
      expect(getMetricDetailsPage).toHaveBeenCalledTimes(
        metricDetailCallsBeforeExport
      );
      expect(getRetainedLicenceAssignmentsPage).not.toHaveBeenCalled();

      expect(assetsCsv.split("\r\n")).toHaveLength(2);
      expect(assetsCsv).toContain('"Package Over"');
      expect(assetsCsv).not.toContain("asset-package-over");
      expect(assetsCsv).not.toContain("PackageLicense:pkg-over");
      expect(sourcesCsv.split("\r\n")).toHaveLength(2);
      expect(sourcesCsv).toContain('"Package Over"');
      expect(sourcesCsv).not.toContain("source-package-over");
      expect(sourcesCsv).not.toContain("asset-package-over");

      expect(csv.downloads).toHaveLength(3);
      expect(csv.downloads[0]).toMatch(
        /^entitlements-licence-holdings-\d{4}-\d{2}-\d{2}\.csv$/u
      );
      expect(csv.downloads[1]).toMatch(
        /^entitlements-asset-register-\d{4}-\d{2}-\d{2}\.csv$/u
      );
      expect(csv.downloads[2]).toMatch(
        /^entitlements-linked-salesforce-records-\d{4}-\d{2}-\d{2}\.csv$/u
      );
    } finally {
      csv.restore();
    }
  });

  it("keeps capped-result messaging visible and warns that the CSV contains visible rows only", async () => {
    const csv = installCsvDownloadMocks();

    try {
      const element = createComponent({
        assets: [defaultAssets()[0]],
        assetTotalCount: 2
      });
      const toastHandler = jest.fn();
      element.addEventListener("lightning__showtoast", toastHandler);
      await settle();
      await openDisclosure(element, "entitlements-section-asset-register");

      expect(
        element.shadowRoot.querySelector('[data-id="assets-truncation"]')
          .textContent
      ).toContain("Showing 1 of 2 assets");

      element.shadowRoot
        .querySelector('[data-id="asset-register-export"]')
        .click();
      await settle();

      expect(toastHandler).toHaveBeenCalledWith(
        expect.objectContaining({
          detail: expect.objectContaining({
            title: "CSV exported from visible rows",
            message: expect.stringContaining("Additional records may exist"),
            variant: "warning"
          })
        })
      );
    } finally {
      csv.restore();
    }
  });

  it("catches blocked downloads and shows the safe error toast", async () => {
    const originalCreateObjectURL = URL.createObjectURL;
    URL.createObjectURL = jest.fn(() => {
      throw new Error("unsafe browser detail");
    });

    try {
      const element = createComponent();
      const toastHandler = jest.fn();
      element.addEventListener("lightning__showtoast", toastHandler);
      await settle();

      element.shadowRoot
        .querySelector('[data-id="licence-holdings-export"]')
        .click();
      await settle();

      expect(toastHandler).toHaveBeenCalledWith(
        expect.objectContaining({
          detail: expect.objectContaining({
            title: "Unable to export CSV",
            message:
              "The CSV could not be prepared or downloaded safely. No CSV was downloaded.",
            variant: "error"
          })
        })
      );
    } finally {
      URL.createObjectURL = originalCreateObjectURL;
    }
  });

  it("renders exactly four neutral factual summaries and preserves null versus zero", async () => {
    const element = createComponent();
    await settle();

    const cards = summaryCards(element);
    const text = element.shadowRoot.textContent;

    expect(cards).toHaveLength(4);
    expect(cards.map((card) => card.textContent.trim())).toEqual(
      expect.arrayContaining([
        expect.stringContaining("Licence types observed5"),
        expect.stringContaining("Holdings requiring review3"),
        expect.stringContaining("Fully allocated holdings1"),
        expect.stringContaining("Capacity not captured1")
      ])
    );
    cards.forEach((card) => {
      expect(card.className).toBe("summary-card");
      expect(card.className).not.toMatch(/success|healthy|good/iu);
    });
    expect(text).toContain("Fully allocated");
    expect(text).toContain("Over-assigned");
    expect(text).toContain("Not captured");
    expect(text).not.toContain("Healthy");

    element.shadowRoot.querySelector('[data-id="holding-view-toggle"]').click();
    await settle();
    expect(element.shadowRoot.textContent).toContain(
      "0 of 10 assigned · 10 available"
    );
    expect(element.shadowRoot.textContent).toContain("Not applicable");
  });

  it("defaults to review items, searches every group, combines all filters with AND, and clears to the default", async () => {
    const element = createComponent();
    await settle();

    expect(
      element.shadowRoot.querySelector('[data-group-key="salesforce"]')
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector('[data-group-key="permission-set"]')
    ).not.toBeNull();
    expect(
      element.shadowRoot.querySelector('[data-group-key="package"]')
    ).not.toBeNull();

    changeValue(
      element.shadowRoot.querySelector('[data-id="holding-search"]'),
      "Package Over"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="holding-type-filter"]'),
      "package"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="holding-allocation-filter"]'),
      "over-assigned"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="holding-expiry-filter"]'),
      "expired"
    );
    await settle();

    const filteredRows = element.shadowRoot.querySelectorAll(
      ".holding-group tbody tr"
    );
    expect(filteredRows).toHaveLength(1);
    expect(filteredRows[0].textContent).toContain("Package Over");

    element.shadowRoot
      .querySelector('[data-id="holding-clear-filters"]')
      .click();
    await settle();

    expect(element.shadowRoot.textContent).toContain("Analytics PSL");
    expect(element.shadowRoot.textContent).toContain("Package Missing");
    expect(element.shadowRoot.textContent).not.toContain(
      "0 of 10 assigned · 10 available"
    );
  });

  it("falls back to a grouped all-holdings view when none require review", async () => {
    installHoldingPages({
      [METRIC_KEYS.salesforce]: [
        detailRow({
          id: "only-available",
          name: "Salesforce",
          sourceObjectApiName: "UserLicense",
          summary: "Total 10 | Used 1 | Available 9",
          available: 9
        })
      ]
    });

    const element = createComponent();
    await settle();

    expect(
      element.shadowRoot.querySelector('[data-id="no-review-fallback"]')
        .textContent
    ).toContain("None require review");
    expect(
      element.shadowRoot.querySelector('[data-group-key="salesforce"]')
    ).not.toBeNull();
    expect(element.shadowRoot.textContent).toContain(
      "1 of 10 assigned · 9 available"
    );
  });

  it.each([
    ["not_retained", "No retained evidence"],
    ["not_assessed", "Not assessed"],
    ["unavailable", "Unavailable"]
  ])("renders the canonical %s holding state", async (state, label) => {
    getMetricDetailsPage.mockResolvedValue({
      rows: [],
      hasMore: false,
      nextCursor: null,
      availabilityState: state,
      unavailableReason: "fixture reason"
    });
    const element = createComponent();
    await settle();

    expect(
      element.shadowRoot.querySelector('[data-id="holdings-state"]').textContent
    ).toContain(label);
    summaryCards(element).forEach((card) => {
      expect(card.textContent).toContain(label);
    });
  });

  it("shows Top Issues observed holdings without retained detail as no retained evidence", async () => {
    getMetricDetailsPage.mockResolvedValue({
      rows: [],
      hasMore: false,
      nextCursor: null,
      availabilityState: "not_retained",
      unavailableReason:
        "Licence holding detail was not retained at this evidence level.",
      effectiveEvidenceLevel: "TopIssues"
    });
    const element = createComponent();
    await settle();

    expect(getMetricDetailsPage).toHaveBeenCalledTimes(3);
    expect(
      new Set(
        getMetricDetailsPage.mock.calls.map(([request]) => request.metricKey)
      )
    ).toEqual(new Set(Object.values(METRIC_KEYS)));
    summaryCards(element).forEach((card) => {
      expect(card.textContent).toContain("No retained evidence");
      expect(card.textContent).not.toContain("0 — None found");
    });
    expect(
      element.shadowRoot.querySelector('[data-id="holdings-state"]').textContent
    ).toContain("No retained evidence");
    expect(element.shadowRoot.textContent).toContain(
      "Licence holding detail was not retained at this evidence level."
    );
  });

  it("does not count a partly retained licence register as complete", async () => {
    const retained = holdingFixture();
    getMetricDetailsPage.mockImplementation(({ metricKey }) =>
      Promise.resolve({
        rows: metricKey === METRIC_KEYS.salesforce ? retained[metricKey] : [],
        hasMore: false,
        availabilityState:
          metricKey === METRIC_KEYS.salesforce ? "available" : "not_retained",
        unavailableReason:
          metricKey === METRIC_KEYS.salesforce
            ? null
            : "Licence holding detail was not retained at this evidence level."
      })
    );
    const element = createComponent();
    await settle();

    summaryCards(element).forEach((card) => {
      expect(card.textContent).toContain("No retained evidence");
    });
  });

  it("keeps None found and 0 — None found distinct", async () => {
    installHoldingPages({});
    const element = createComponent();
    await settle();

    expect(
      element.shadowRoot.querySelector('[data-id="holdings-empty"]').textContent
    ).toContain("None found");
    summaryCards(element).forEach((card) => {
      expect(card.textContent).toContain("0 — None found");
    });
  });

  it.each([["TopIssues"], ["Balanced"]])(
    "renders %s holdings as non-interactive Everything-required evidence",
    async (effectiveEvidenceLevel) => {
      installHoldingPages(
        {
          [METRIC_KEYS.package]: [
            detailRow({
              id: `detail-${effectiveEvidenceLevel}`,
              name: `${effectiveEvidenceLevel} package`,
              sourceObjectApiName: "PackageLicense",
              summary: "Allowed 5 | Used 1 | Available 4",
              available: 4,
              assignmentCaptureStatus: "Complete",
              assignmentExpectedCount: 1,
              assignmentCapturedCount: 1
            })
          ]
        },
        effectiveEvidenceLevel
      );
      const element = createComponent();
      await settle();

      expect(
        element.shadowRoot.querySelector('[data-id="open-assignments"]')
      ).toBeNull();
      expect(
        element.shadowRoot.querySelector('[data-id="assignment-state"]')
          .textContent
      ).toContain("Everything scan required");
      expect(getRetainedLicenceAssignmentsPage).not.toHaveBeenCalled();
    }
  );

  it("fails closed for an unsupported evidence level and a sparse retained row", async () => {
    installHoldingPages(
      {
        [METRIC_KEYS.package]: [
          {
            application: "Allowed 1 | Used 0 | Available 1",
            countValue: 1,
            platform: isoDateFromToday(1),
            riskLevel: "Info",
            assignmentCaptureStatus: "Complete",
            assignmentExpectedCount: 0,
            assignmentCapturedCount: 0,
            assignmentLegacy: false
          }
        ]
      },
      "FutureLevel"
    );
    const element = createComponent();
    await settle();

    const state = element.shadowRoot.querySelector(
      '[data-id="assignment-state"]'
    );
    expect(state.textContent).toContain("Not assessed");
    expect(state.dataset.assignmentState).toBe("not-assessed");
    expect(state.dataset.holdingId).toBe("package-0-Unknown licence");
    state.click();
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
    ).toBeNull();
    expect(getRetainedLicenceAssignmentsPage).not.toHaveBeenCalled();
  });

  it("renders the Everything assignment-action state matrix from retained evidence", async () => {
    installHoldingPages({
      [METRIC_KEYS.package]: [
        detailRow({
          id: "detail-complete-positive",
          name: "Complete positive",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 2 | Available 3",
          available: 3,
          assignmentCaptureStatus: "Complete",
          assignmentExpectedCount: 2,
          assignmentCapturedCount: 2
        }),
        detailRow({
          id: "detail-incomplete-positive",
          name: "Incomplete positive",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 3 | Available 2",
          available: 2,
          assignmentCaptureStatus: "Incomplete",
          assignmentExpectedCount: 3,
          assignmentCapturedCount: 1
        }),
        detailRow({
          id: "detail-complete-zero",
          name: "Complete zero",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 0 | Available 5",
          available: 5,
          assignmentCaptureStatus: "Complete",
          assignmentExpectedCount: 0,
          assignmentCapturedCount: 0
        }),
        detailRow({
          id: "detail-unavailable",
          name: "Unavailable",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 2 | Available 3",
          available: 3,
          assignmentCaptureStatus: "Unavailable",
          assignmentExpectedCount: 2,
          assignmentCapturedCount: 0
        }),
        detailRow({
          id: "detail-unavailable-positive",
          name: "Unavailable with retained rows",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 2 | Available 3",
          available: 3,
          assignmentCaptureStatus: "Unavailable",
          assignmentExpectedCount: 2,
          assignmentCapturedCount: 2
        }),
        detailRow({
          id: "detail-legacy",
          name: "Legacy",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 2 | Available 3",
          available: 3,
          assignmentCaptureStatus: "Not captured",
          assignmentExpectedCount: null,
          assignmentCapturedCount: 0,
          assignmentLegacy: true
        }),
        detailRow({
          id: "detail-not-captured",
          name: "Not captured without legacy marker",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 2 | Available 3",
          available: 3,
          assignmentCaptureStatus: "Not captured",
          assignmentExpectedCount: null,
          assignmentCapturedCount: 0,
          assignmentLegacy: false
        }),
        detailRow({
          id: "detail-incomplete-zero",
          name: "Incomplete zero known",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 2 | Available 3",
          available: 3,
          assignmentCaptureStatus: "Incomplete",
          assignmentExpectedCount: 2,
          assignmentCapturedCount: 0
        }),
        detailRow({
          id: "detail-incomplete-zero-known-zero",
          name: "Incomplete zero expected zero",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 0 | Available 5",
          available: 5,
          assignmentCaptureStatus: "Incomplete",
          assignmentExpectedCount: 0,
          assignmentCapturedCount: 0
        }),
        detailRow({
          id: "detail-incomplete-zero-unknown",
          name: "Incomplete zero unknown",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 0 | Available 5",
          available: 5,
          assignmentCaptureStatus: "Incomplete",
          assignmentExpectedCount: null,
          assignmentCapturedCount: 0
        }),
        detailRow({
          id: "detail-unsupported",
          name: "Unsupported state",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 5 | Used 2 | Available 3",
          available: 3,
          assignmentCaptureStatus: "Unexpected",
          assignmentExpectedCount: 2,
          assignmentCapturedCount: 0
        })
      ]
    });
    const element = createComponent();
    await settle();
    const buttonsByHolding = new Map(
      Array.from(
        element.shadowRoot.querySelectorAll('[data-id="open-assignments"]')
      ).map((button) => [button.dataset.holdingId, button])
    );
    const statesByHolding = new Map(
      Array.from(
        element.shadowRoot.querySelectorAll('[data-id="assignment-state"]')
      ).map((state) => [state.dataset.holdingId, state])
    );

    expect(
      buttonsByHolding.get("detail-complete-positive").textContent
    ).toContain("View assignments");
    expect(
      buttonsByHolding
        .get("detail-complete-positive")
        .getAttribute("aria-label")
    ).toBe("View assignments for Complete positive");
    expect(
      buttonsByHolding.get("detail-complete-positive").dataset.assignmentState
    ).toBe("complete");
    expect(
      buttonsByHolding.get("detail-incomplete-positive").textContent
    ).toContain("View captured assignments");
    expect(
      buttonsByHolding
        .get("detail-incomplete-positive")
        .getAttribute("aria-label")
    ).toBe("View captured assignments for Incomplete positive");
    expect(
      buttonsByHolding.get("detail-incomplete-positive").dataset.assignmentState
    ).toBe("incomplete-captured");
    expect(statesByHolding.get("detail-complete-zero").textContent).toContain(
      "0 assignments"
    );
    expect(
      statesByHolding.get("detail-complete-zero").dataset.assignmentState
    ).toBe("complete-zero");
    expect(statesByHolding.get("detail-unavailable").textContent).toContain(
      "Unavailable"
    );
    expect(
      statesByHolding.get("detail-unavailable").dataset.assignmentState
    ).toBe("unavailable");
    expect(
      statesByHolding.get("detail-unavailable-positive").textContent
    ).toContain("Unavailable");
    expect(
      statesByHolding.get("detail-unavailable-positive").dataset.assignmentState
    ).toBe("unavailable");
    expect(buttonsByHolding.has("detail-unavailable-positive")).toBe(false);
    expect(statesByHolding.get("detail-legacy").textContent).toContain(
      "Not retained for this scan"
    );
    expect(statesByHolding.get("detail-not-captured").textContent).toContain(
      "Not retained for this scan"
    );
    expect(
      statesByHolding.get("detail-not-captured").dataset.assignmentState
    ).toBe("not-retained");
    expect(
      statesByHolding.get("detail-incomplete-zero").textContent.trim()
    ).toBe("Incomplete");
    expect(
      statesByHolding.get("detail-incomplete-zero").dataset.assignmentState
    ).toBe("incomplete-zero-known");
    expect(
      statesByHolding
        .get("detail-incomplete-zero-known-zero")
        .textContent.trim()
    ).toBe("Incomplete");
    expect(
      statesByHolding.get("detail-incomplete-zero-known-zero").dataset
        .assignmentState
    ).toBe("incomplete-zero-known");
    expect(
      statesByHolding.get("detail-incomplete-zero-unknown").textContent.trim()
    ).toBe("Incomplete");
    expect(
      statesByHolding.get("detail-incomplete-zero-unknown").dataset
        .assignmentState
    ).toBe("incomplete-zero-unknown");
    expect(statesByHolding.get("detail-unsupported").textContent).toContain(
      "Not assessed"
    );
    expect(
      statesByHolding.get("detail-unsupported").dataset.assignmentState
    ).toBe("not-assessed");
    expect(buttonsByHolding.size).toBe(2);
    statesByHolding.forEach((state) => state.click());
    const staleAction = buttonsByHolding.get("detail-complete-positive");
    staleAction.dataset.holdingId = "missing-holding";
    staleAction.click();
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
    ).toBeNull();
    expect(getRetainedLicenceAssignmentsPage).not.toHaveBeenCalled();
  });

  it.each([
    ["blank", ""],
    ["null", null],
    ["missing", undefined]
  ])(
    "renders a %s effective evidence level as non-interactive not-retained evidence",
    async (_description, effectiveEvidenceLevel) => {
      const rowsByMetric = {
        [METRIC_KEYS.package]: [
          detailRow({
            id: `detail-missing-evidence-${_description}`,
            name: `Missing evidence ${_description}`,
            sourceObjectApiName: "PackageLicense",
            summary: "Allowed 5 | Used 1 | Available 4",
            available: 4,
            assignmentCaptureStatus: "Complete",
            assignmentExpectedCount: 1,
            assignmentCapturedCount: 1
          })
        ]
      };
      getMetricDetailsPage.mockImplementation(({ metricKey, cursor }) => {
        const rows = rowsByMetric[metricKey] || [];
        return Promise.resolve({
          rows: cursor ? [] : rows,
          hasMore: false,
          nextCursor: null,
          availabilityState: "available",
          unavailableReason: null,
          effectiveEvidenceLevel
        });
      });
      const element = createComponent();
      await settle();

      const state = element.shadowRoot.querySelector(
        '[data-id="assignment-state"]'
      );
      expect(state.textContent).toContain("Not retained for this scan");
      expect(state.dataset.assignmentState).toBe("not-retained");
      expect(
        element.shadowRoot.querySelector('[data-id="open-assignments"]')
      ).toBeNull();
      state.click();
      await settle();
      expect(
        element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
      ).toBeNull();
      expect(getRetainedLicenceAssignmentsPage).not.toHaveBeenCalled();
    }
  );

  it("retains the Complete-positive accessible modal, Escape close, focus return, and DTO ID boundary", async () => {
    const rawAssigneeUserId = "005000000000077AAA";
    getRetainedLicenceAssignmentsPage.mockResolvedValueOnce({
      rows: [
        {
          assigneeUserId: rawAssigneeUserId,
          displayName: "Complete Assigned User",
          username: "COMPLETE_ASSIGNED_USER_PLACEHOLDER",
          activeState: "Active",
          capturedAt: "2026-07-20T10:00:00.000Z"
        }
      ],
      hasMore: false,
      nextCursor: null,
      totalCount: 1,
      captureStatus: "Complete",
      expectedCount: 1,
      capturedCount: 1,
      legacy: false,
      message: "Complete - captured 1 of 1 expected assignments"
    });
    const element = createComponent();
    await settle();
    const openButton = Array.from(
      element.shadowRoot.querySelectorAll('[data-id="open-assignments"]')
    ).find((button) => button.dataset.holdingId === "detail-package-over");
    const focusSpy = jest.spyOn(openButton, "focus");

    expect(openButton.textContent).toContain("View assignments");
    expect(openButton.getAttribute("aria-label")).toBe(
      "View assignments for Package Over"
    );
    expect(openButton.getAttribute("aria-label")).not.toContain(
      rawAssigneeUserId
    );
    openButton.click();
    await settle();

    const dialog = element.shadowRoot.querySelector(
      '[data-id="assignment-dialog"]'
    );
    expect(dialog.getAttribute("role")).toBe("dialog");
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.textContent).toContain("COMPLETE_ASSIGNED_USER_PLACEHOLDER");
    expect(dialog.textContent).not.toContain(rawAssigneeUserId);

    dialog.dispatchEvent(
      new KeyboardEvent("keydown", { key: "Escape", bubbles: true })
    );
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
    ).toBeNull();
    expect(focusSpy).toHaveBeenCalled();
  });

  it("opens an accessible assignment drill-down, pages retained rows, searches server-side, and returns focus", async () => {
    const firstAssigneeUserId = "005000000000001AAA";
    const secondAssigneeUserId = "005000000000002AAA";
    const rowsByMetric = holdingFixture();
    rowsByMetric[METRIC_KEYS.package][0] = {
      ...rowsByMetric[METRIC_KEYS.package][0],
      assignmentCaptureStatus: "Incomplete",
      assignmentExpectedCount: 3,
      assignmentCapturedCount: 2
    };
    installHoldingPages(rowsByMetric);
    getRetainedLicenceAssignmentsPage
      .mockResolvedValueOnce({
        rows: [
          {
            assigneeUserId: firstAssigneeUserId,
            displayName: "Assigned User One",
            username: "ASSIGNED_USER_ONE_PLACEHOLDER",
            activeState: "Active",
            capturedAt: "2026-07-20T10:00:00.000Z"
          }
        ],
        hasMore: true,
        nextCursor: "opaque-cursor-1",
        totalCount: 2,
        captureStatus: "Incomplete",
        expectedCount: 3,
        capturedCount: 2,
        legacy: false,
        message: "Incomplete - captured 2 of 3 expected assignments"
      })
      .mockResolvedValueOnce({
        rows: [
          {
            assigneeUserId: secondAssigneeUserId,
            displayName: "Assigned User Two",
            username: "ASSIGNED_USER_TWO_PLACEHOLDER",
            activeState: "Inactive",
            capturedAt: null
          }
        ],
        hasMore: false,
        nextCursor: null,
        totalCount: 2,
        captureStatus: "Incomplete",
        expectedCount: 3,
        capturedCount: 2,
        legacy: false,
        message: "Incomplete - captured 2 of 3 expected assignments"
      })
      .mockResolvedValueOnce({
        rows: [],
        hasMore: false,
        nextCursor: null,
        totalCount: 0,
        captureStatus: "Incomplete",
        expectedCount: 3,
        capturedCount: 2,
        legacy: false,
        message: "Incomplete - captured 2 of 3 expected assignments"
      });

    const element = createComponent();
    await settle();
    const openButton = Array.from(
      element.shadowRoot.querySelectorAll('[data-id="open-assignments"]')
    ).find((button) => button.dataset.holdingId === "detail-package-over");
    const focusSpy = jest.spyOn(openButton, "focus");

    expect(openButton.getAttribute("aria-label")).toBe(
      "View captured assignments for Package Over"
    );
    expect(openButton.textContent).toContain("View captured assignments");
    openButton.click();
    await settle();

    const dialog = element.shadowRoot.querySelector(
      '[data-id="assignment-dialog"]'
    );
    expect(dialog.getAttribute("role")).toBe("dialog");
    expect(dialog.getAttribute("aria-modal")).toBe("true");
    expect(dialog.textContent).toContain("Package Over");
    expect(dialog.textContent).toContain("ASSIGNED_USER_ONE_PLACEHOLDER");
    expect(dialog.textContent).not.toContain(firstAssigneeUserId);
    expect(dialog.textContent).toContain(
      "Incomplete - captured 2 of 3 expected assignments"
    );
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-coverage-note"]')
        .textContent
    ).toContain("this view never queries live assignments");
    expect(dialog.textContent).toContain(
      "Showing 1 of 2 retained assignments — more available"
    );

    element.shadowRoot
      .querySelector('[data-id="assignment-load-more"]')
      .click();
    await settle();
    expect(dialog.textContent).toContain("ASSIGNED_USER_TWO_PLACEHOLDER");
    expect(dialog.textContent).not.toContain(secondAssigneeUserId);
    expect(dialog.querySelectorAll("tbody tr")).toHaveLength(2);
    expect(dialog.querySelectorAll("tbody tr")[0].textContent).toContain(
      "ASSIGNED_USER_ONE_PLACEHOLDER"
    );
    expect(getRetainedLicenceAssignmentsPage).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({ cursor: "opaque-cursor-1" })
    );

    changeValue(
      element.shadowRoot.querySelector('[data-id="assignment-search"]'),
      "ASSIGNED_USER_THREE_PLACEHOLDER"
    );
    await settle();
    expect(getRetainedLicenceAssignmentsPage).toHaveBeenLastCalledWith(
      expect.objectContaining({
        licenceFamily: "Package Licence",
        holdingId: "050000000000001AAA",
        searchTerm: "ASSIGNED_USER_THREE_PLACEHOLDER",
        cursor: null
      })
    );

    dialog.dispatchEvent(
      new KeyboardEvent("keydown", { key: "Enter", bubbles: true })
    );
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
    ).not.toBeNull();

    dialog.dispatchEvent(
      new KeyboardEvent("keydown", { key: "Escape", bubbles: true })
    );
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
    ).toBeNull();
    expect(focusSpy).toHaveBeenCalled();
  });

  it("decorates retained assignments with stable local keys and drops raw Salesforce IDs", () => {
    const assigneeUserId = "005000000000099AAA";
    const row = {
      assigneeUserId,
      displayName: "Assigned User",
      username: "ASSIGNED_USER_PLACEHOLDER",
      activeState: "Active",
      capturedAt: "2026-07-20T10:00:00.000Z"
    };
    const decoratorContext = {
      factualValue: (value) => value || "Not captured"
    };
    const decorate =
      SecurityObservatoryEntitlementsAssetsTab.prototype.decorateAssignment;

    const firstDecoration = decorate.call(decoratorContext, row, 7);
    const repeatedDecoration = decorate.call(decoratorContext, row, 7);

    expect(firstDecoration).toEqual(repeatedDecoration);
    expect(firstDecoration.id).toBe("assignment-7");
    expect(firstDecoration).not.toHaveProperty("assigneeUserId");
    expect(JSON.stringify(firstDecoration)).not.toContain(assigneeUserId);
  });

  it("renders legacy assignment evidence as factual text without a drill-down", async () => {
    const rowsByMetric = holdingFixture();
    rowsByMetric[METRIC_KEYS.package][0] = {
      ...rowsByMetric[METRIC_KEYS.package][0],
      assignmentCaptureStatus: "Not captured",
      assignmentExpectedCount: null,
      assignmentCapturedCount: 0,
      assignmentLegacy: true
    };
    installHoldingPages(rowsByMetric);
    const element = createComponent();
    await settle();
    const legacyState = Array.from(
      element.shadowRoot.querySelectorAll('[data-id="assignment-state"]')
    ).find((state) => state.dataset.holdingId === "detail-package-over");

    expect(legacyState.textContent).toContain("Not retained for this scan");
    expect(legacyState.dataset.assignmentState).toBe("not-retained");
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
    ).toBeNull();
    expect(getRetainedLicenceAssignmentsPage).not.toHaveBeenCalled();
  });

  it("renders factual assignment unavailable and search-empty states", async () => {
    getRetainedLicenceAssignmentsPage.mockRejectedValueOnce({
      body: { message: "access denied" }
    });
    const element = createComponent();
    await settle();
    const openButton = Array.from(
      element.shadowRoot.querySelectorAll('[data-id="open-assignments"]')
    ).find((button) => button.dataset.holdingId === "detail-package-over");
    openButton.click();
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignments-unavailable"]')
        .textContent
    ).toContain(
      "Unavailable — retained assignment evidence could not be retrieved"
    );

    element.shadowRoot.querySelector('[data-id="assignment-close"]').click();
    await settle();

    getRetainedLicenceAssignmentsPage.mockResolvedValueOnce({
      rows: [],
      hasMore: false,
      nextCursor: null,
      totalCount: 0,
      captureStatus: "Complete",
      expectedCount: 2,
      capturedCount: 2,
      legacy: false,
      message: "Complete - captured 2 of 2 expected assignments"
    });
    openButton.click();
    await settle();
    changeValue(
      element.shadowRoot.querySelector('[data-id="assignment-search"]'),
      "missing user"
    );
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignments-empty"]')
        .textContent
    ).toContain("None found");
  });

  it("keeps asset sections collapsed, filters approved sources, and excludes Connected Apps", async () => {
    const element = createComponent();
    await settle();

    const assetSection = disclosure(
      element,
      "entitlements-section-asset-register"
    );
    const sourceSection = disclosure(
      element,
      "entitlements-section-linked-salesforce-records"
    );
    expect(assetSection.open).toBe(false);
    expect(sourceSection.open).toBe(false);

    await openDisclosure(element, "entitlements-section-asset-register");
    await openDisclosure(
      element,
      "entitlements-section-linked-salesforce-records"
    );

    const assetsTable = element.shadowRoot.querySelector(
      '[data-id="assets-table"]'
    );
    const sourcesTable = element.shadowRoot.querySelector(
      '[data-id="asset-sources-table"]'
    );
    expect(assetsTable.rows).toHaveLength(1);
    expect(sourcesTable.rows).toHaveLength(1);
    expect(assetsTable.rows[0].name).toBe("Package Over");
    expect(sourcesTable.rows[0].sourceObjectApiName).toBe("PackageLicense");
    expect(element.shadowRoot.textContent).not.toContain(
      "Connected App Raw Source"
    );
    expect(element.shadowRoot.textContent).not.toContain("Healthy");

    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-search"]'),
      "no match"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-type-filter"]'),
      "managedpackage"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-status-filter"]'),
      "observed"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-source-search"]'),
      "Package Over"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-source-type-filter"]'),
      "PackageLicense"
    );
    changeValue(
      element.shadowRoot.querySelector(
        '[data-id="asset-source-status-filter"]'
      ),
      "observed"
    );
    await settle();

    expect(
      element.shadowRoot.querySelector('[data-id="assets-empty"]')
    ).not.toBeNull();
    expect(
      element.shadowRoot.querySelector('[data-id="asset-sources-table"]').rows
    ).toHaveLength(1);
  });

  it("renders known and unknown 200-row truncation messages without fabricating a total", async () => {
    const assets = Array.from({ length: 200 }, (_, index) => ({
      id: `asset-${index}`,
      assetId: `asset-${index}`,
      assetKey: `PackageLicense:${index}`,
      name: `Package ${index}`,
      assetType: "Managed Package",
      assetStatus: "Active"
    }));
    const sources = Array.from({ length: 200 }, (_, index) => ({
      id: `source-${index}`,
      securityAssetId: `asset-${index}`,
      securityAssetName: `Package ${index}`,
      sourceRecordName: `Package ${index}`,
      sourceNameDisplay: `Package ${index}`,
      sourceObjectApiName: "PackageLicense",
      sourceTypeDisplay: "Package licence",
      sourceStatusDisplay: "Active"
    }));
    const element = createComponent({
      assets,
      assetTotalCount: 315,
      assetSources: sources,
      assetSourceTotalCount: undefined
    });
    await settle();
    await openDisclosure(element, "entitlements-section-asset-register");
    await openDisclosure(
      element,
      "entitlements-section-linked-salesforce-records"
    );

    expect(
      element.shadowRoot.querySelector('[data-id="assets-truncation"]')
        .textContent
    ).toContain("Showing 200 of 315 assets — results truncated");
    expect(
      element.shadowRoot.querySelector('[data-id="asset-sources-truncation"]')
        .textContent
    ).toContain(
      "Showing the first 200 linked Salesforce records — additional records may exist"
    );
  });

  it("handles an absent scan, public section routing, and a later scan selection without duplicate reloads", async () => {
    const element = createComponent({ selectedScanId: undefined });
    await settle();

    expect(getMetricDetailsPage).not.toHaveBeenCalled();
    expect(
      element.shadowRoot.querySelector('[data-id="holdings-state"]').textContent
    ).toContain("Not assessed");

    element.openSection();
    element.openSection("assetRegister");
    await settle();
    expect(
      disclosure(element, "entitlements-section-asset-register").open
    ).toBe(true);

    element.selectedScanId = "a01000000000002AAA";
    await settle();
    expect(getMetricDetailsPage).toHaveBeenCalledTimes(3);

    element.selectedScanId = "a01000000000002AAA";
    await settle();
    expect(getMetricDetailsPage).toHaveBeenCalledTimes(3);
  });

  it("ignores stale holding evidence when the selected scan changes", async () => {
    const oldRequests = [];
    const latestRequests = [];
    getMetricDetailsPage.mockImplementation(({ scanId, metricKey }) => {
      const request = deferredPromise();
      const target =
        scanId === "a01000000000001AAA" ? oldRequests : latestRequests;
      target.push({ metricKey, request });
      return request.promise;
    });

    const element = createComponent();
    await settle();
    expect(oldRequests).toHaveLength(3);

    element.selectedScanId = "a01000000000002AAA";
    await settle();
    expect(latestRequests).toHaveLength(3);

    latestRequests.forEach(({ metricKey, request }) => {
      request.resolve({
        rows: [
          detailRow({
            id: `latest-${metricKey}`,
            name: `Latest ${metricKey}`,
            sourceObjectApiName: "PackageLicense",
            summary: "Total 1 | Used 1 | Available 0",
            available: 0,
            holdingId: `latest-${metricKey}`,
            assignmentCaptureStatus: "Complete",
            assignmentExpectedCount: 1,
            assignmentCapturedCount: 1
          })
        ],
        hasMore: false,
        nextCursor: null,
        availabilityState: "available",
        effectiveEvidenceLevel: "Everything"
      });
    });
    await settle();

    oldRequests.forEach(({ metricKey, request }) => {
      request.resolve({
        rows: [
          detailRow({
            id: `stale-${metricKey}`,
            name: `Stale ${metricKey}`,
            sourceObjectApiName: "PackageLicense",
            summary: "Total 1 | Used 0 | Available 1",
            available: 1,
            holdingId: `stale-${metricKey}`,
            assignmentCaptureStatus: "Not captured",
            assignmentExpectedCount: null,
            assignmentCapturedCount: 0,
            assignmentLegacy: true
          })
        ],
        hasMore: false,
        nextCursor: null,
        availabilityState: "available",
        effectiveEvidenceLevel: null
      });
    });
    await settle();

    expect(element.shadowRoot.textContent).toContain(
      `Latest ${METRIC_KEYS.package}`
    );
    expect(element.shadowRoot.textContent).not.toContain(
      `Stale ${METRIC_KEYS.package}`
    );
    expect(
      element.shadowRoot.querySelectorAll('[data-id="open-assignments"]')
    ).toHaveLength(3);
  });

  it("renders a factual holdings error when the retained detail request rejects", async () => {
    getMetricDetailsPage.mockRejectedValue({
      message: "detail request failed"
    });
    const element = createComponent();
    await settle();

    expect(
      element.shadowRoot.querySelector('[data-id="holdings-state"]').textContent
    ).toContain("Unavailable — detail request failed");
  });

  it("discloses holdings truncation when a server page cannot advance", async () => {
    getMetricDetailsPage.mockImplementation(({ metricKey }) =>
      Promise.resolve({
        rows: [
          detailRow({
            id: `detail-${metricKey}`,
            name: `Holding ${metricKey}`,
            sourceObjectApiName: "PackageLicense",
            summary: "Total 10 | Used 1 | Available 9",
            available: 9
          })
        ],
        hasMore: true,
        nextCursor: null,
        availabilityState: "available"
      })
    );
    const element = createComponent();
    await settle();

    expect(
      element.shadowRoot.querySelector('[data-id="holdings-truncation"]')
        .textContent
    ).toContain(
      "Showing the first 3 retained holdings — additional records may exist"
    );
  });

  it("filters asset and source rows independently and forwards asset row actions", async () => {
    const element = createComponent({
      assets: [
        {
          id: "asset-package",
          assetId: "asset-package",
          assetKey: "PackageLicense:package",
          name: "Package asset",
          assetType: "Managed Package",
          assetStatus: "Observed"
        },
        {
          id: "asset-user",
          assetId: "asset-user",
          assetKey: "UserLicense:user",
          name: "User licence asset",
          assetType: "Salesforce User Licence",
          assetStatus: "Expired"
        }
      ],
      assetSources: [
        {
          id: "source-package",
          securityAssetId: "asset-package",
          securityAssetName: "Package asset",
          sourceRecordName: "Package asset",
          sourceNameDisplay: "Package asset",
          sourceTypeDisplay: "Package licence",
          sourceStatusDisplay: "Observed",
          sourceObjectApiName: "PackageLicense"
        },
        {
          id: "source-user",
          securityAssetId: "asset-user",
          securityAssetName: "User licence asset",
          sourceRecordName: "User licence asset",
          sourceNameDisplay: "User licence asset",
          sourceTypeDisplay: "Salesforce user licence",
          sourceStatusDisplay: "Expired",
          sourceObjectApiName: "UserLicense"
        }
      ]
    });
    const rowAction = jest.fn();
    element.addEventListener("assetrowaction", rowAction);
    await settle();
    await openDisclosure(element, "entitlements-section-asset-register");
    await openDisclosure(
      element,
      "entitlements-section-linked-salesforce-records"
    );

    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-type-filter"]'),
      "managedpackage"
    );
    await settle();
    let assetsTable = element.shadowRoot.querySelector(
      '[data-id="assets-table"]'
    );
    expect(assetsTable.rows.map((row) => row.name)).toEqual(["Package asset"]);

    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-type-filter"]'),
      "all"
    );
    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-status-filter"]'),
      "expired"
    );
    await settle();
    assetsTable = element.shadowRoot.querySelector('[data-id="assets-table"]');
    expect(assetsTable.rows.map((row) => row.name)).toEqual([
      "User licence asset"
    ]);

    assetsTable.dispatchEvent(
      new CustomEvent("rowaction", {
        detail: { action: { name: "open_asset" }, row: assetsTable.rows[0] }
      })
    );
    expect(rowAction).toHaveBeenCalledWith(
      expect.objectContaining({
        detail: expect.objectContaining({ row: assetsTable.rows[0] })
      })
    );

    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-source-type-filter"]'),
      "UserLicense"
    );
    await settle();
    let sourcesTable = element.shadowRoot.querySelector(
      '[data-id="asset-sources-table"]'
    );
    expect(sourcesTable.rows.map((row) => row.sourceNameDisplay)).toEqual([
      "User licence asset"
    ]);

    changeValue(
      element.shadowRoot.querySelector('[data-id="asset-source-type-filter"]'),
      "all"
    );
    changeValue(
      element.shadowRoot.querySelector(
        '[data-id="asset-source-status-filter"]'
      ),
      "observed"
    );
    await settle();
    sourcesTable = element.shadowRoot.querySelector(
      '[data-id="asset-sources-table"]'
    );
    expect(sourcesTable.rows.map((row) => row.sourceNameDisplay)).toEqual([
      "Package asset"
    ]);
  });

  it("shows explicit complete zero without an asset link or assignment request", async () => {
    installHoldingPages({
      [METRIC_KEYS.package]: [
        detailRow({
          id: "detail-unlinked",
          name: "Unlinked package",
          sourceObjectApiName: "PackageLicense",
          summary: "Allowed 1 | Used 1 | Available 0",
          available: 0,
          assignmentCaptureStatus: "Complete",
          assignmentExpectedCount: 0,
          assignmentCapturedCount: 0
        })
      ]
    });
    const element = createComponent({ assets: [], assetSources: [] });
    await settle();
    const assignmentState = element.shadowRoot.querySelector(
      '[data-id="assignment-state"]'
    );

    expect(assignmentState.textContent).toContain("0 assignments");
    expect(assignmentState.dataset.assignmentState).toBe("complete-zero");
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
    ).toBeNull();
    expect(getRetainedLicenceAssignmentsPage).not.toHaveBeenCalled();
  });

  it("keeps source labels distinct without repeating selected-scan metadata", async () => {
    const element = createComponent();
    await settle();
    await openDisclosure(element, "entitlements-section-asset-register");
    await openDisclosure(
      element,
      "entitlements-section-linked-salesforce-records"
    );

    const pageText = element.shadowRoot.textContent;
    const licenceSource = element.shadowRoot.querySelector(
      '[data-id="licence-evidence-source"]'
    );

    expect(licenceSource.textContent).toContain("Retained licence evidence");
    expect(pageText).not.toContain("SCAN-000042");
    expect(pageText).not.toContain("20 July 2026, 14:35");
    expect(
      element.shadowRoot.querySelector('[data-id="selected-scan-reference"]')
    ).toBeNull();
    expect(
      element.shadowRoot.querySelector('[data-id="selected-scan-timestamp"]')
    ).toBeNull();
    expect(element.shadowRoot.textContent).toContain(
      "Current Observatory records"
    );
    expect(element.shadowRoot.textContent).toContain(
      "Current Observatory source links"
    );
  });
  it("#63 refreshes same-ID holdings and preserves the search draft", async () => {
    const element = createComponent();
    await settle();
    const input = element.shadowRoot.querySelector(
      '[data-id="holding-search"]'
    );
    input.value = "Package";
    input.dispatchEvent(new CustomEvent("change"));
    await settle();
    const calls = getMetricDetailsPage.mock.calls.length;
    const rows = holdingFixture();
    rows[METRIC_KEYS.package][0].subjectName = "Package Updated";
    rows[METRIC_KEYS.package][0].sourceRecordName = "Package Updated";
    installHoldingPages(rows);
    await element.refreshData();
    await settle();
    expect(getMetricDetailsPage.mock.calls.length).toBe(calls + 3);
    expect(
      element.shadowRoot.querySelector('[data-id="holding-search"]').value
    ).toBe("Package");
    expect(element.shadowRoot.textContent).toContain("Package Updated");
  });

  it("#63 discards pre-refresh holdings responses", async () => {
    let finishOld;
    getMetricDetailsPage.mockImplementationOnce(
      () =>
        new Promise((resolve) => {
          finishOld = resolve;
        })
    );
    const element = createComponent();
    await settle();
    installHoldingPages();
    await element.refreshData();
    await settle();
    finishOld({
      rows: [
        detailRow({
          id: "old",
          name: "OBSOLETE HOLDING",
          sourceObjectApiName: "UserLicense",
          summary: "Total 5 | Used 6 | Available -1",
          available: -1
        })
      ],
      hasMore: false,
      availabilityState: "available"
    });
    await settle();
    expect(element.shadowRoot.textContent).not.toContain("OBSOLETE HOLDING");
    expect(element.shadowRoot.textContent).toContain("Package Over");
  });

  it("#63 resets assignment cursors on same-ID refresh", async () => {
    getRetainedLicenceAssignmentsPage.mockResolvedValue({
      rows: [{ displayName: "Old assignment" }],
      hasMore: true,
      nextCursor: "old-cursor",
      captureStatus: "Complete",
      totalCount: 2,
      capturedCount: 2
    });
    const element = createComponent();
    await settle();
    element.shadowRoot.querySelector('[data-id="open-assignments"]').click();
    await settle();
    getRetainedLicenceAssignmentsPage.mockResolvedValue({
      rows: [{ displayName: "Fresh assignment" }],
      hasMore: false,
      nextCursor: null,
      captureStatus: "Complete",
      totalCount: 1,
      capturedCount: 1
    });
    await element.refreshData();
    await settle();
    expect(getRetainedLicenceAssignmentsPage).toHaveBeenLastCalledWith(
      expect.objectContaining({ scanId: element.selectedScanId, cursor: null })
    );
    expect(element.shadowRoot.textContent).toContain("Fresh assignment");
    expect(element.shadowRoot.textContent).not.toContain("Old assignment");
  });
  it.each(["unavailable", "not_assessed"])(
    "#63 follow-up accepts successful %s holdings",
    async (state) => {
      const element = createComponent();
      await settle();
      getMetricDetailsPage.mockResolvedValue({
        rows: [],
        availabilityState: state,
        unavailableReason: "Not retained in this scan",
        hasMore: false
      });
      await expect(element.refreshData()).resolves.toBeUndefined();
      await settle();
      expect(element.shadowRoot.textContent).toContain(
        state === "unavailable" ? "Unavailable" : "Not assessed"
      );
    }
  );

  it("#63 follow-up keeps an absent holding truthful without a refresh failure", async () => {
    const element = createComponent();
    await settle();
    element.shadowRoot.querySelector('[data-id="open-assignments"]').click();
    await settle();
    getMetricDetailsPage.mockResolvedValue({
      rows: [],
      availabilityState: "unavailable",
      unavailableReason: "Not retained",
      hasMore: false
    });
    await expect(element.refreshData()).resolves.toBeUndefined();
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
        .textContent
    ).toContain("This holding is not available in the current scan");
    await expect(element.refreshData()).resolves.toBeUndefined();
  });

  it("#63 follow-up reports genuine holding failure then clears it after successful unavailable reads", async () => {
    const element = createComponent();
    await settle();
    getMetricDetailsPage.mockRejectedValue(new Error("holding read failed"));
    await expect(element.refreshData()).rejects.toThrow(
      "Retained licence evidence could not be refreshed"
    );
    getMetricDetailsPage.mockResolvedValue({
      rows: [],
      availabilityState: "unavailable",
      hasMore: false
    });
    await expect(element.refreshData()).resolves.toBeUndefined();
  });

  it("#63 follow-up reports genuine assignment failure then clears it on retry", async () => {
    const element = createComponent();
    await settle();
    element.shadowRoot.querySelector('[data-id="open-assignments"]').click();
    await settle();
    getRetainedLicenceAssignmentsPage.mockRejectedValue(
      new Error("assignment read failed")
    );
    await expect(element.refreshData()).rejects.toThrow(
      "Retained licence evidence could not be refreshed"
    );
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
        .textContent
    ).toContain("retained assignment evidence could not be retrieved");
    getRetainedLicenceAssignmentsPage.mockResolvedValue({
      rows: [],
      captureStatus: "Not captured",
      message: "Assignment identities were not retained",
      hasMore: false
    });
    await expect(element.refreshData()).resolves.toBeUndefined();
    await settle();
    expect(
      element.shadowRoot.querySelector('[data-id="assignment-dialog"]')
        .textContent
    ).not.toContain("could not be retrieved");
  });

  it.each(["failure", "success"])(
    "#63 follow-up ignores obsolete assignment %s during a newer refresh",
    async (outcome) => {
      let resolveOld, rejectOld;
      getRetainedLicenceAssignmentsPage.mockReturnValueOnce(
        new Promise((resolve, reject) => {
          resolveOld = resolve;
          rejectOld = reject;
        })
      );
      const element = createComponent();
      await settle();
      element.shadowRoot.querySelector('[data-id="open-assignments"]').click();
      await settle();
      getRetainedLicenceAssignmentsPage.mockResolvedValue({
        rows: [{ displayName: "CURRENT ASSIGNMENT" }],
        captureStatus: "Complete",
        hasMore: false
      });
      await expect(element.refreshData()).resolves.toBeUndefined();
      if (outcome === "failure") rejectOld(new Error("OBSOLETE FAILURE"));
      else
        resolveOld({
          rows: [{ displayName: "OBSOLETE ASSIGNMENT" }],
          hasMore: false
        });
      await settle();
      const dialog = element.shadowRoot.querySelector(
        '[data-id="assignment-dialog"]'
      );
      expect(dialog.textContent).toContain("CURRENT ASSIGNMENT");
      expect(dialog.textContent).not.toContain("OBSOLETE");
      expect(dialog.textContent).not.toContain("could not be retrieved");
    }
  );
  it("#63 follow-up joins newer refresh ownership before reporting a current read failure", async () => {
    const element = createComponent();
    await settle();
    let finishOld, failCurrent;
    const oldRead = new Promise((resolve) => {
      finishOld = resolve;
    });
    getMetricDetailsPage.mockReturnValue(oldRead);
    let settled = false;
    const first = element.refreshData().then(
      () => {
        settled = true;
        return "success";
      },
      () => {
        settled = true;
        return "failure";
      }
    );
    const currentRead = new Promise((resolve, reject) => {
      failCurrent = reject;
    });
    getMetricDetailsPage.mockReturnValue(currentRead);
    const second = element.refreshData().catch(() => "failure");
    finishOld({ rows: [], availabilityState: "unavailable" });
    await settle();
    expect(settled).toBe(false);
    failCurrent(new Error("current read failed"));
    await expect(first).resolves.toBe("failure");
    await expect(second).resolves.toBe("failure");
    getMetricDetailsPage.mockResolvedValue({
      rows: [],
      availabilityState: "unavailable"
    });
    await expect(element.refreshData()).resolves.toBeUndefined();
  });
});
