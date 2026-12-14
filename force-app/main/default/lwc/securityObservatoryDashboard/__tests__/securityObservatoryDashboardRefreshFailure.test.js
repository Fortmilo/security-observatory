import { createElement } from "lwc";
import SecurityObservatoryDashboard from "c/securityObservatoryDashboard";
import getLatestDashboard from "@salesforce/apex/SecurityObservatoryController.getLatestDashboard";

jest.mock(
  "@salesforce/apex/SecurityObservatoryController.getLatestDashboard",
  () => {
    const { createApexTestWireAdapter } = require("@salesforce/sfdx-lwc-jest");
    return { default: createApexTestWireAdapter(jest.fn()) };
  },
  { virtual: true }
);

const flushPromises = async () => {
  await Promise.resolve();
  await Promise.resolve();
};

function mountDashboard() {
  const element = createElement("c-security-observatory-dashboard", {
    is: SecurityObservatoryDashboard
  });
  document.body.appendChild(element);
  return element;
}

function dashboardResponse() {
  return {
    findings: [],
    metrics: [],
    details: [],
    assets: [],
    assetSources: [],
    assetUsages: [],
    requiredRoles: [],
    scannerFamilyStatuses: [],
    checkStatuses: [],
    canRunScan: false,
    canViewAdminConfiguration: false,
    canManageSettings: false,
    latestScan: null,
    findingSeverityCounts: {},
    retentionFootprint: {},
    setupReadiness: {}
  };
}

describe("dashboard wire failure copy", () => {
  afterEach(() => {
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  });

  it("uses fixed first-load copy without claiming evidence is retained", async () => {
    const element = mountDashboard();
    getLatestDashboard.error({
      body: { message: "System.LimitException: Regex too complicated" }
    });
    await flushPromises();

    const text = element.shadowRoot.textContent;
    expect(text).toContain(
      "The Security Observatory dashboard could not be loaded. Use Refresh to retry."
    );
    expect(text).not.toContain("Regex too complicated");
    expect(text).not.toContain("Previously loaded evidence is shown");
  });

  it("retains existing evidence truthfully and clears failure after success", async () => {
    const element = mountDashboard();
    getLatestDashboard.emit(dashboardResponse());
    await flushPromises();

    getLatestDashboard.error({
      body: { message: "System.LimitException: Regex too complicated" }
    });
    await flushPromises();

    expect(element.shadowRoot.textContent).toContain(
      "Previously loaded evidence is shown; use Refresh to retry."
    );
    expect(element.shadowRoot.textContent).not.toContain(
      "Regex too complicated"
    );

    getLatestDashboard.emit(dashboardResponse());
    await flushPromises();
    expect(element.shadowRoot.textContent).not.toContain(
      "Previously loaded evidence is shown; use Refresh to retry."
    );
  });
});
